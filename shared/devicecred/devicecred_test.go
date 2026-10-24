package devicecred

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"

	protocol "github.com/lanmusec/teleporter/proto"
)

var testNow = time.Unix(1_700_000_000, 0).UTC()

func newIdentity(t *testing.T) (crypto.PrivKey, crypto.PubKey, peer.ID) {
	t.Helper()
	priv, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	pid, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatalf("peer id: %v", err)
	}
	return priv, pub, pid
}

func issueTestCred(t *testing.T) (*protocol.DeviceCredential, crypto.PrivKey, crypto.PubKey, peer.ID) {
	t.Helper()
	centerPriv, centerPub, _ := newIdentity(t)
	devicePriv, _, deviceID := newIdentity(t)
	cred, err := Issue(centerPriv, 11, 22, deviceID, []uint64{3, 1, 3}, 7, testNow, time.Hour)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return cred, devicePriv, centerPub, deviceID
}

func TestIssueAndVerify(t *testing.T) {
	cred, _, centerPub, deviceID := issueTestCred(t)

	claims, err := ClaimsOf(cred)
	if err != nil {
		t.Fatalf("claims: %v", err)
	}
	if got, want := claims.Networks, []uint64{1, 3}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("networks = %v, want %v", got, want)
	}
	if claims.PeerID != deviceID {
		t.Fatalf("peer = %s, want %s", claims.PeerID, deviceID)
	}
	if !claims.IssuedAt.Equal(testNow) || !claims.ExpiresAt.Equal(testNow.Add(time.Hour)) {
		t.Fatalf("times = %v..%v", claims.IssuedAt, claims.ExpiresAt)
	}

	now := testNow.Add(time.Minute)
	if err := Verify(centerPub, cred, now); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifyForPeer(centerPub, cred, deviceID, now); err != nil {
		t.Fatalf("verify for peer: %v", err)
	}

	encoded, err := Encode(cred)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if err := Verify(centerPub, decoded, now); err != nil {
		t.Fatalf("verify decoded: %v", err)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	cred, _, centerPub, _ := issueTestCred(t)
	_, _, otherPeer := newIdentity(t)

	cases := map[string]func(*protocol.DeviceCredential){
		"device_id":       func(c *protocol.DeviceCredential) { c.DeviceId++ },
		"user_id":         func(c *protocol.DeviceCredential) { c.UserId++ },
		"peer_id":         func(c *protocol.DeviceCredential) { c.PeerId = []byte(otherPeer) },
		"networks":        func(c *protocol.DeviceCredential) { c.Networks = []uint64{1, 2} },
		"policy_revision": func(c *protocol.DeviceCredential) { c.PolicyRevision++ },
		"issued_at":       func(c *protocol.DeviceCredential) { c.IssuedAt++ },
		"expires_at":      func(c *protocol.DeviceCredential) { c.ExpiresAt += 3600 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tampered := proto.Clone(cred).(*protocol.DeviceCredential)
			mutate(tampered)
			if err := Verify(centerPub, tampered, testNow.Add(time.Minute)); !errors.Is(err, ErrSignature) {
				t.Fatalf("verify tampered = %v, want ErrSignature", err)
			}
		})
	}

	unsigned := proto.Clone(cred).(*protocol.DeviceCredential)
	unsigned.Signature = nil
	if err := Verify(centerPub, unsigned, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("unsigned = %v, want ErrSignature", err)
	}

	_, wrongPub, _ := newIdentity(t)
	if err := Verify(wrongPub, cred, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong center key = %v, want ErrSignature", err)
	}
}

func TestVerifyPeerBinding(t *testing.T) {
	cred, _, centerPub, _ := issueTestCred(t)
	_, _, otherPeer := newIdentity(t)
	if err := VerifyForPeer(centerPub, cred, otherPeer, testNow); !errors.Is(err, ErrPeerMismatch) {
		t.Fatalf("verify for wrong peer = %v, want ErrPeerMismatch", err)
	}
}

func TestVerifyTimeBounds(t *testing.T) {
	cred, _, centerPub, _ := issueTestCred(t)

	if err := Verify(centerPub, cred, testNow.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired = %v, want ErrExpired", err)
	}
	if err := Verify(centerPub, cred, testNow.Add(-3*time.Minute)); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("future = %v, want ErrNotYetValid", err)
	}
	if err := Verify(centerPub, cred, testNow.Add(-time.Minute)); err != nil {
		t.Fatalf("within clock skew: %v", err)
	}
}

func TestClaimsOfMalformed(t *testing.T) {
	cred, _, _, _ := issueTestCred(t)

	bad := map[string]*protocol.DeviceCredential{
		"nil":          nil,
		"device_id":    proto.Clone(cred).(*protocol.DeviceCredential),
		"peer_id":      proto.Clone(cred).(*protocol.DeviceCredential),
		"expiry_order": proto.Clone(cred).(*protocol.DeviceCredential),
	}
	bad["device_id"].DeviceId = 0
	bad["peer_id"].PeerId = []byte("not-a-peer")
	bad["expiry_order"].ExpiresAt = bad["expiry_order"].IssuedAt

	for name, c := range bad {
		if _, err := ClaimsOf(c); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s claims = %v, want ErrMalformed", name, err)
		}
	}
}

func TestAuthRoundTrip(t *testing.T) {
	cred, devicePriv, centerPub, _ := issueTestCred(t)
	_, _, centerPeer := newIdentity(t)
	audience := centerPeer.String()
	ts := testNow.Unix()

	sig, err := SignAuth(devicePriv, cred, ActionRefresh, audience, ts)
	if err != nil {
		t.Fatalf("sign auth: %v", err)
	}
	if err := VerifyAuth(centerPub, cred, ActionRefresh, audience, ts, sig, testNow); err != nil {
		t.Fatalf("verify auth: %v", err)
	}
	if err := VerifyAuth(centerPub, cred, ActionDiscover, audience, ts, sig, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong action = %v, want ErrSignature", err)
	}
	if err := VerifyAuth(centerPub, cred, ActionRefresh, centerPeer.String()+"x", ts, sig, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong audience = %v, want ErrSignature", err)
	}
	if err := VerifyAuth(centerPub, cred, ActionRefresh, audience, ts-600, sig, testNow); !errors.Is(err, ErrStaleAuth) {
		t.Fatalf("stale auth = %v, want ErrStaleAuth", err)
	}
	if err := VerifyAuth(centerPub, cred, ActionRefresh, audience, ts, sig, testNow.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired credential = %v, want ErrExpired", err)
	}
}

func TestSignAuthPeerMismatch(t *testing.T) {
	cred, _, _, _ := issueTestCred(t)
	otherPriv, _, _ := newIdentity(t)
	if _, err := SignAuth(otherPriv, cred, ActionRefresh, "gateway", testNow.Unix()); !errors.Is(err, ErrPeerMismatch) {
		t.Fatalf("sign with other key = %v, want ErrPeerMismatch", err)
	}
}

func TestVerifyAuthRejectsTampering(t *testing.T) {
	cred, devicePriv, centerPub, _ := issueTestCred(t)
	ts := testNow.Unix()
	sig, err := SignAuth(devicePriv, cred, ActionRefresh, "gateway", ts)
	if err != nil {
		t.Fatal(err)
	}

	tampered := proto.Clone(cred).(*protocol.DeviceCredential)
	tampered.PolicyRevision++
	if err := VerifyAuth(centerPub, tampered, ActionRefresh, "gateway", ts, sig, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered = %v, want ErrSignature", err)
	}

	otherPriv, _, _ := newIdentity(t)
	badSig, err := otherPriv.Sign([]byte("nope"))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuth(centerPub, cred, ActionRefresh, "gateway", ts, badSig, testNow); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad proof = %v, want ErrSignature", err)
	}
}

func TestIssueRejectsInvalidInput(t *testing.T) {
	centerPriv, _, _ := newIdentity(t)
	_, _, devicePeer := newIdentity(t)

	if _, err := Issue(centerPriv, 0, 1, devicePeer, nil, 0, testNow, time.Hour); !errors.Is(err, ErrMalformed) {
		t.Errorf("device_id 0 = %v", err)
	}
	if _, err := Issue(centerPriv, 1, 1, devicePeer, nil, 0, testNow, 0); !errors.Is(err, ErrMalformed) {
		t.Errorf("ttl 0 = %v", err)
	}
	if _, err := Issue(centerPriv, 1, 1, "bad-peer", nil, 0, testNow, time.Hour); !errors.Is(err, ErrMalformed) {
		t.Errorf("bad peer = %v", err)
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	if _, err := Decode(nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("nil = %v", err)
	}
	if _, err := Decode([]byte{0xff, 0xff}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("garbage = %v", err)
	}
}
