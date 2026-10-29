package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/lanmusec/teleporter/porter/engine/device"
	"github.com/lanmusec/teleporter/porter/engine/engine"
	"github.com/lanmusec/teleporter/porter/engine/rpc"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

const (
	testNetworkUID = uint64(7)
	testDeviceID   = uint64(11)
	testUserID     = uint64(22)
	testVIP        = "10.250.0.2"
)

// overlayCenter is a minimal tcenter: ClientID enroll/refresh plus the overlay
// join/sync/heartbeat control protocol. It deliberately has no gateway, so the
// engine session has no data plane.
type overlayCenter struct {
	node    *p2p.Node
	priv    libp2pcrypto.PrivKey
	pub     libp2pcrypto.PubKey
	pubB    []byte
	revoked atomic.Bool
	beats   atomic.Int64

	tagMu sync.Mutex
	tag   [sessionauth.TagSize]byte
}

func (c *overlayCenter) setTag(tag [sessionauth.TagSize]byte) {
	c.tagMu.Lock()
	c.tag = tag
	c.tagMu.Unlock()
}

func (c *overlayCenter) sessionTag() [sessionauth.TagSize]byte {
	c.tagMu.Lock()
	defer c.tagMu.Unlock()
	return c.tag
}

// requireTag mirrors the center: Sync/Heartbeat must carry the join tag.
func (c *overlayCenter) requireTag(raw []byte) bool {
	tag := c.sessionTag()
	return len(raw) == sessionauth.TagSize && bytes.Equal(raw, tag[:])
}

func startOverlayCenter(t *testing.T, log *slog.Logger) *overlayCenter {
	t.Helper()
	priv, pub, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := p2p.New(p2p.Options{
		IdentityKey: priv,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Logger:      log,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubB, err := libp2pcrypto.MarshalPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	c := &overlayCenter{node: node, priv: priv, pub: pub, pubB: pubB}
	node.Host.SetStreamHandler(libp2pprotocol.ID(protocol.ClientID), c.handleClient)
	node.Host.SetStreamHandler(libp2pprotocol.ID(protocol.OverlayID), c.handleOverlay)
	t.Cleanup(func() { _ = node.Close() })
	return c
}

func (c *overlayCenter) endpoint() string {
	return c.node.Host.Addrs()[0].String() + "/p2p/" + c.node.Host.ID().String()
}

func (c *overlayCenter) networks() []*protocol.NetworkInfo {
	return []*protocol.NetworkInfo{{Uid: testNetworkUID, Id: "net-a", Name: "Network A", PolicyRevision: 1}}
}

func (c *overlayCenter) issue(peerID peer.ID, now time.Time) (*protocol.DeviceCredential, error) {
	return devicecred.Issue(c.priv, testDeviceID, testUserID, peerID, []uint64{testNetworkUID}, 1, now, time.Hour)
}

func (c *overlayCenter) handleClient(stream network.Stream) {
	defer stream.Close()
	var req protocol.ClientRequest
	if err := protocol.ReadMsg(stream, &req); err != nil {
		return
	}
	now := time.Now()
	var resp protocol.ClientResponse
	switch k := req.GetKind().(type) {
	case *protocol.ClientRequest_Enroll:
		if k.Enroll.GetPassword() != "pw" {
			resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{
				Code: protocol.ClientError_CODE_INVALID_CREDENTIALS, Message: "bad credentials",
			}}
			break
		}
		cred, err := c.issue(peer.ID(k.Enroll.GetPeerId()), now)
		if err != nil {
			return
		}
		resp.Kind = &protocol.ClientResponse_Enroll{Enroll: &protocol.EnrollResponse{
			Credential: cred, Networks: c.networks(), CenterPublicKey: c.pubB, RenewIntervalSec: 30,
		}}
	case *protocol.ClientRequest_Refresh:
		if c.revoked.Load() {
			resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{
				Code: protocol.ClientError_CODE_DEVICE_REVOKED, Message: "device revoked",
			}}
			break
		}
		auth := k.Refresh.GetAuth()
		cred, err := devicecred.Decode(auth.GetCredential())
		if err != nil || verifyDeviceAuth(c.pub, cred, devicecred.ActionRefresh, c.node.Host.ID().String(), auth, now, stream.Conn().RemotePeer()) != nil {
			resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{
				Code: protocol.ClientError_CODE_UNAUTHORIZED, Message: "invalid device auth",
			}}
			break
		}
		next, err := c.issue(peer.ID(cred.GetPeerId()), now)
		if err != nil {
			return
		}
		resp.Kind = &protocol.ClientResponse_Refresh{Refresh: &protocol.RefreshResponse{
			Credential: next, Networks: c.networks(), RenewIntervalSec: 30,
		}}
	default:
		resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{
			Code: protocol.ClientError_CODE_INVALID_REQUEST, Message: "unsupported",
		}}
	}
	_ = protocol.WriteMsg(stream, &resp)
}

func (c *overlayCenter) handleOverlay(stream network.Stream) {
	defer stream.Close()
	var req protocol.OverlayRequest
	if err := protocol.ReadMsg(stream, &req); err != nil {
		return
	}
	now := time.Now()
	var resp protocol.OverlayResponse
	authFor := func(auth *protocol.DeviceAuth, action devicecred.Action) error {
		cred, err := devicecred.Decode(auth.GetCredential())
		if err != nil {
			return err
		}
		return verifyDeviceAuth(c.pub, cred, action, c.node.Host.ID().String(), auth, now, stream.Conn().RemotePeer())
	}
	fail := func(code protocol.OverlayError_Code, msg string) {
		resp.Kind = &protocol.OverlayResponse_Error{Error: &protocol.OverlayError{Code: code, Message: msg}}
	}
	if c.revoked.Load() {
		fail(protocol.OverlayError_CODE_DEVICE_REVOKED, "device revoked")
		_ = protocol.WriteMsg(stream, &resp)
		return
	}
	switch k := req.GetKind().(type) {
	case *protocol.OverlayRequest_Join:
		if err := authFor(k.Join.GetAuth(), devicecred.ActionOverlayJoin); err != nil {
			fail(protocol.OverlayError_CODE_UNAUTHENTICATED, err.Error())
			break
		}
		tag, err := sessionauth.NewTag()
		if err != nil {
			fail(protocol.OverlayError_CODE_INTERNAL, err.Error())
			break
		}
		c.setTag(tag)
		resp.Kind = &protocol.OverlayResponse_Join{Join: &protocol.OverlayJoinResponse{
			VirtualIp: testVIP, PolicyRevision: 1, RenewIntervalSec: 1, CenterPublicKey: c.pubB,
			SessionTag: append([]byte(nil), tag[:]...),
		}}
	case *protocol.OverlayRequest_Sync:
		if err := authFor(k.Sync.GetAuth(), devicecred.ActionOverlaySync); err != nil {
			fail(protocol.OverlayError_CODE_UNAUTHENTICATED, err.Error())
			break
		}
		if !c.requireTag(k.Sync.GetSessionTag()) {
			fail(protocol.OverlayError_CODE_SESSION_SUPERSEDED, "session replaced")
			break
		}
		tag := c.sessionTag()
		resp.Kind = &protocol.OverlayResponse_Sync{Sync: &protocol.OverlaySyncResponse{
			VirtualIp: testVIP, PolicyRevision: 1, CenterPublicKey: c.pubB,
			SessionTag: append([]byte(nil), tag[:]...),
		}}
	case *protocol.OverlayRequest_Heartbeat:
		if err := authFor(k.Heartbeat.GetAuth(), devicecred.ActionOverlayHeartbeat); err != nil {
			fail(protocol.OverlayError_CODE_UNAUTHENTICATED, err.Error())
			break
		}
		if !c.requireTag(k.Heartbeat.GetSessionTag()) {
			fail(protocol.OverlayError_CODE_SESSION_SUPERSEDED, "session replaced")
			break
		}
		c.beats.Add(1)
		tag := c.sessionTag()
		resp.Kind = &protocol.OverlayResponse_Heartbeat{Heartbeat: &protocol.OverlayHeartbeatResponse{
			PolicyRevision: 1, RenewIntervalSec: 1,
			SessionTag: append([]byte(nil), tag[:]...),
		}}
	default:
		fail(protocol.OverlayError_CODE_INVALID_REQUEST, "unsupported")
	}
	_ = protocol.WriteMsg(stream, &resp)
}

func verifyDeviceAuth(centerPub libp2pcrypto.PubKey, cred *protocol.DeviceCredential, action devicecred.Action,
	audience string, auth *protocol.DeviceAuth, now time.Time, remote peer.ID) error {
	if cred == nil {
		return devicecred.ErrMalformed
	}
	if err := devicecred.VerifyForPeer(centerPub, cred, remote, now); err != nil {
		return err
	}
	return devicecred.VerifyAuth(centerPub, cred, action, audience, auth.GetTimestamp(), auth.GetSignature(), now)
}

func readErrorCode(t *testing.T, r *rpc.Reader, id uint64) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		msg, err := r.Read()
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if msg.Kind == rpc.KindEvent {
			continue
		}
		if msg.Kind != rpc.KindResponse || msg.ID != id {
			t.Fatalf("unexpected message: %+v", msg)
		}
		if msg.Error == nil {
			t.Fatalf("request %d succeeded, want error", id)
		}
		return msg.Error.Code
	}
	t.Fatalf("timeout waiting for response %d", id)
	return ""
}

func readResponse(t *testing.T, r *rpc.Reader, id uint64) json.RawMessage {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		msg, err := r.Read()
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if msg.Kind == rpc.KindEvent {
			continue
		}
		if msg.Kind != rpc.KindResponse || msg.ID != id {
			t.Fatalf("unexpected message: %+v", msg)
		}
		if msg.Error != nil {
			t.Fatalf("request %d error: %v", id, msg.Error)
		}
		return msg.Result
	}
	t.Fatalf("timeout waiting for response %d", id)
	return nil
}

type controlPair struct {
	eng    *engine.Engine
	writer *rpc.Writer
	reader *rpc.Reader
	done   chan error
	stop   context.CancelFunc
	conn   net.Conn
}

func startControlPair(t *testing.T, logger *slog.Logger) *controlPair {
	t.Helper()
	eng, err := engine.New(engine.Settings{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(eng, logger, "test")
	if err != nil {
		t.Fatal(err)
	}
	serverConn, clientConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeConn(ctx, serverConn) }()
	cp := &controlPair{eng: eng, writer: rpc.NewWriter(clientConn), reader: rpc.NewReader(clientConn),
		done: done, stop: cancel, conn: clientConn}
	t.Cleanup(func() {
		cancel()
		_ = clientConn.Close()
		eng.Shutdown()
	})
	return cp
}

func (cp *controlPair) hello(t *testing.T) {
	t.Helper()
	if err := cp.writer.WriteRequest(1, "hello", map[string]string{
		"protocol_version": rpc.ProtocolVersion, "app_version": "test", "nonce": "n",
	}); err != nil {
		t.Fatal(err)
	}
	_ = readResponse(t, cp.reader, 1)
}

func waitState(t *testing.T, eng *engine.Engine, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if eng.Status().State == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("engine state = %q, want %q", eng.Status().State, want)
}

func TestControlOverlayLifecycle(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	center := startOverlayCenter(t, logger)
	cp := startControlPair(t, logger)
	cp.hello(t)

	// Protocol version mismatch after hello is rejected.
	if err := cp.writer.WriteRequest(10, "hello", map[string]string{"protocol_version": "0.0"}); err != nil {
		t.Fatal(err)
	}
	if code := readErrorCode(t, cp.reader, 10); code != "version_mismatch" {
		t.Fatalf("version mismatch code = %q", code)
	}

	// Wrong password surfaces a stable error code.
	badParams, _ := json.Marshal(map[string]string{
		"center": center.endpoint(), "username": "alice", "password": "wrong",
		"device_name": "pc", "platform": "linux",
	})
	if err := cp.writer.WriteRequest(11, "enroll", json.RawMessage(badParams)); err != nil {
		t.Fatal(err)
	}
	if code := readErrorCode(t, cp.reader, 11); code != "invalid_credentials" {
		t.Fatalf("bad password code = %q", code)
	}

	enrollParams, _ := json.Marshal(map[string]string{
		"center": center.endpoint(), "username": "alice", "password": "pw",
		"device_name": "pc", "platform": "linux",
	})
	if err := cp.writer.WriteRequest(2, "enroll", json.RawMessage(enrollParams)); err != nil {
		t.Fatal(err)
	}
	var result engine.EnrollResult
	if err := json.Unmarshal(readResponse(t, cp.reader, 2), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status.State != engine.StateOnline {
		t.Fatalf("enroll status = %+v", result.Status)
	}
	if result.DeviceKey == "" || result.Credential == "" || result.CenterPublicKey == "" {
		t.Fatalf("enroll result missing secrets: %+v", result)
	}
	if result.Status.VirtualIP != testVIP || len(result.Status.Networks) != 1 || result.Status.PeerID == "" {
		t.Fatalf("enroll status = %+v", result.Status)
	}
	if result.Status.CaptureState != "disabled" {
		t.Fatalf("capture state = %q", result.Status.CaptureState)
	}

	// The engine must heartbeat with the join's session tag; the fake center
	// answers a missing or mismatched tag with CODE_SESSION_SUPERSEDED.
	heartbeatDeadline := time.Now().Add(5 * time.Second)
	for center.beats.Load() == 0 && time.Now().Before(heartbeatDeadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if center.beats.Load() == 0 {
		t.Fatal("engine did not heartbeat with the session tag")
	}

	if err := cp.writer.WriteRequest(3, "status", nil); err != nil {
		t.Fatal(err)
	}
	var st engine.Status
	if err := json.Unmarshal(readResponse(t, cp.reader, 3), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != engine.StateOnline || st.VirtualIP != testVIP {
		t.Fatalf("status = %+v", st)
	}

	if err := cp.writer.WriteRequest(4, "refresh", nil); err != nil {
		t.Fatal(err)
	}
	var refreshed engine.Status
	if err := json.Unmarshal(readResponse(t, cp.reader, 4), &refreshed); err != nil {
		t.Fatal(err)
	}
	if refreshed.State != engine.StateOnline {
		t.Fatalf("refresh status = %+v", refreshed)
	}

	// Revocation ends the overlay session and surfaces unauthorized.
	center.revoked.Store(true)
	if err := cp.writer.WriteRequest(5, "refresh", nil); err != nil {
		t.Fatal(err)
	}
	if code := readErrorCode(t, cp.reader, 5); code != "device_revoked" {
		t.Fatalf("revoked refresh code = %q", code)
	}
	waitState(t, cp.eng, engine.StateUnauthorized)

	if err := cp.writer.WriteRequest(6, "shutdown", nil); err != nil {
		t.Fatal(err)
	}
	_ = readResponse(t, cp.reader, 6)
	select {
	case err := <-cp.done:
		if err != nil {
			t.Fatalf("control serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("control did not exit after shutdown")
	}
	center.revoked.Store(false)

	// A saved device key/credential can unlock a fresh engine and lock again.
	keyB, err := base64.StdEncoding.DecodeString(result.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := device.Unmarshal(keyB)
	if err != nil {
		t.Fatal(err)
	}
	credB, err := base64.StdEncoding.DecodeString(result.Credential)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := devicecred.Decode(credB)
	if err != nil {
		t.Fatal(err)
	}

	cp2 := startControlPair(t, logger)
	cp2.hello(t)
	unlockParams, _ := json.Marshal(map[string]string{
		"center": center.endpoint(), "device_key": result.DeviceKey, "credential": result.Credential,
	})
	if err := cp2.writer.WriteRequest(2, "unlock", json.RawMessage(unlockParams)); err != nil {
		t.Fatal(err)
	}
	var unlocked engine.UnlockResult
	if err := json.Unmarshal(readResponse(t, cp2.reader, 2), &unlocked); err != nil {
		t.Fatal(err)
	}
	if unlocked.Status.State != engine.StateOnline || unlocked.Status.VirtualIP != testVIP || unlocked.Credential == "" {
		t.Fatalf("unlock result = %+v", unlocked)
	}

	if err := cp2.writer.WriteRequest(3, "lock", nil); err != nil {
		t.Fatal(err)
	}
	var locked engine.Status
	if err := json.Unmarshal(readResponse(t, cp2.reader, 3), &locked); err != nil {
		t.Fatal(err)
	}
	if locked.State != engine.StateLocked {
		t.Fatalf("lock status = %+v", locked)
	}

	// Unlock reuses the provided, still-valid credential.
	if err := cp2.writer.WriteRequest(4, "unlock", json.RawMessage(unlockParams)); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readResponse(t, cp2.reader, 4), &unlocked); err != nil {
		t.Fatal(err)
	}
	if unlocked.Status.State != engine.StateOnline {
		t.Fatalf("re-unlock status = %+v", unlocked.Status)
	}

	if err := cp2.writer.WriteRequest(5, "shutdown", nil); err != nil {
		t.Fatal(err)
	}
	_ = readResponse(t, cp2.reader, 5)
	_ = priv
	_ = cred
}
