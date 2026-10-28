package sessionauth

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"google.golang.org/protobuf/proto"

	protocol "github.com/lanmusec/teleporter/proto"
)

func testKey(t *testing.T) (libp2pcrypto.PrivKey, libp2pcrypto.PubKey) {
	t.Helper()
	priv, pub, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	return priv, pub
}

func testAuth(t *testing.T, priv libp2pcrypto.PrivKey) (*protocol.OverlaySessionAuthorization, peer.ID, peer.ID) {
	t.Helper()
	devicePriv, _, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	devicePeer, err := peer.IDFromPrivateKey(devicePriv)
	if err != nil {
		t.Fatalf("device peer: %v", err)
	}
	gatewayPriv, _, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatalf("gateway key: %v", err)
	}
	gatewayPeer, err := peer.IDFromPrivateKey(gatewayPriv)
	if err != nil {
		t.Fatalf("gateway peer: %v", err)
	}
	tag, err := NewTag()
	if err != nil {
		t.Fatalf("NewTag: %v", err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	auth := &protocol.OverlaySessionAuthorization{
		Version:        Version,
		SessionTag:     tag[:],
		UserId:         7,
		DeviceId:       42,
		PeerId:         []byte(devicePeer),
		GatewayPeerId:  []byte(gatewayPeer),
		VirtualIp:      "10.240.0.10",
		PolicyRevision: 9,
		IssuedAt:       now.Unix(),
		ExpiresAt:      now.Add(90 * time.Second).Unix(),
		Grants: []*protocol.OverlaySessionGrant{
			{AccessGrantId: 5, NetworkUid: 100, DestPrefix: "10.241.1.10/32", Protocol: "tcp", Ports: "443", Mode: "virtual"},
			{AccessGrantId: 0, NetworkUid: 100, DestPrefix: "10.241.1.20/32", Protocol: "any", Ports: "any", Mode: "virtual"},
		},
	}
	if err := Sign(priv, auth); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return auth, devicePeer, gatewayPeer
}

func TestSignVerifyAndAllows(t *testing.T) {
	priv, pub := testKey(t)
	auth, peerID, gatewayID := testAuth(t, priv)
	now := time.Unix(auth.GetIssuedAt(), 0).Add(30 * time.Second)
	verified, err := Verify(pub, auth, now, peerID, gatewayID)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if verified.UserID != 7 || verified.DeviceID != 42 || verified.PolicyRevision != 9 {
		t.Fatalf("verified = %+v", verified)
	}
	if verified.VirtualIP.String() != "10.240.0.10" || !bytes.Equal(verified.Tag[:], auth.GetSessionTag()) {
		t.Fatalf("verified identity = %+v", verified)
	}
	cases := []struct {
		dst     string
		proto   byte
		port    uint16
		grantID uint64
		mode    string
		ok      bool
	}{
		{"10.241.1.10", 6, 443, 5, "virtual", true},
		{"10.241.1.10", 6, 8443, 0, "", false},
		{"10.241.1.10", 17, 443, 0, "", false},
		{"10.241.1.20", 1, 0, 0, "virtual", true},
		{"10.241.1.20", 17, 5353, 0, "virtual", true},
		{"10.241.1.21", 6, 443, 0, "", false},
	}
	for _, tc := range cases {
		grantID, mode, ok := verified.Allows(netip.MustParseAddr(tc.dst), tc.proto, tc.port)
		if grantID != tc.grantID || mode != tc.mode || ok != tc.ok {
			t.Fatalf("Allows(%s,%d,%d) = (%d,%q,%t), want (%d,%q,%t)",
				tc.dst, tc.proto, tc.port, grantID, mode, ok,
				tc.grantID, tc.mode, tc.ok)
		}
	}
}

func TestVerifyRejectsTamperingAndWrongAudience(t *testing.T) {
	priv, pub := testKey(t)
	auth, peerID, gatewayID := testAuth(t, priv)
	now := time.Unix(auth.GetIssuedAt(), 0).Add(time.Second)

	tampered := proto.Clone(auth).(*protocol.OverlaySessionAuthorization)
	tampered.VirtualIp = "10.240.0.11"
	if _, err := Verify(pub, tampered, now, peerID, gatewayID); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered Verify error = %v, want ErrSignature", err)
	}
	if _, err := Verify(pub, auth, now, peer.ID("other-peer"), gatewayID); !errors.Is(err, ErrPeerMismatch) {
		t.Fatalf("wrong peer error = %v", err)
	}
	if _, err := Verify(pub, auth, now, peerID, peer.ID("other-gateway")); !errors.Is(err, ErrGatewayMismatch) {
		t.Fatalf("wrong gateway error = %v", err)
	}
	shortTag := proto.Clone(auth).(*protocol.OverlaySessionAuthorization)
	shortTag.SessionTag = shortTag.SessionTag[:15]
	if _, err := Verify(pub, shortTag, now, peerID, gatewayID); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short tag error = %v", err)
	}
}

func TestVerifyRejectsTimeWindows(t *testing.T) {
	priv, pub := testKey(t)
	auth, peerID, gatewayID := testAuth(t, priv)
	issued := time.Unix(auth.GetIssuedAt(), 0)
	expires := time.Unix(auth.GetExpiresAt(), 0)
	if _, err := Verify(pub, auth, expires, peerID, gatewayID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired error = %v", err)
	}
	if _, err := Verify(pub, auth, issued.Add(-2*DefaultClockSkew), peerID, gatewayID); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("future error = %v", err)
	}
}

func TestTTL(t *testing.T) {
	cases := map[time.Duration]time.Duration{
		10 * time.Second: 60 * time.Second,
		30 * time.Second: 90 * time.Second,
		2 * time.Minute:  300 * time.Second,
	}
	for renew, want := range cases {
		if got := TTL(renew); got != want {
			t.Fatalf("TTL(%s) = %s, want %s", renew, got, want)
		}
	}
}

func TestEncodeDecodeRoundTripAndDeterministicSignature(t *testing.T) {
	priv, _ := testKey(t)
	auth, _, _ := testAuth(t, priv)
	body, err := Encode(auth)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	decoded, err := Decode(body)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	first := append([]byte(nil), auth.GetSignature()...)
	second := proto.Clone(decoded).(*protocol.OverlaySessionAuthorization)
	second.Signature = nil
	if err := Sign(priv, second); err != nil {
		t.Fatalf("re-Sign: %v", err)
	}
	if !bytes.Equal(first, second.GetSignature()) {
		t.Fatal("same authorization produced a different signature")
	}
}
