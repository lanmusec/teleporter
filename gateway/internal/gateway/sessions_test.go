package gateway

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlaydata"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

type testSessionStream struct {
	net.Conn
	peerID  peer.ID
	relayed bool
}

func (s *testSessionStream) RemotePeer() peer.ID { return s.peerID }
func (s *testSessionStream) IsRelayed() bool     { return s.relayed }
func (s *testSessionStream) Reset() error        { return s.Close() }

type authFixture struct {
	mgr      *sessionManager
	signer   libp2pcrypto.PrivKey
	device   peer.ID
	gateway  peer.ID
	tag      [sessionauth.TagSize]byte
	vip      netip.Addr
	packets  chan []byte
	activeMu sync.Mutex
	active   [][]netip.Addr
}

func newAuthFixture(t *testing.T) *authFixture {
	t.Helper()
	signer, pub, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	gatewayKey, _, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := peer.IDFromPrivateKey(gatewayKey)
	if err != nil {
		t.Fatal(err)
	}
	deviceKey, _, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	device, err := peer.IDFromPrivateKey(deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := sessionauth.NewTag()
	if err != nil {
		t.Fatal(err)
	}
	packets := make(chan []byte, 4)
	f := &authFixture{
		signer: signer, device: device, gateway: gateway, tag: tag,
		vip: netip.MustParseAddr("10.240.0.10"), packets: packets,
	}
	f.mgr = newSessionManager(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		newGatewayMetrics(),
		func(packet []byte) error {
			select {
			case packets <- append([]byte(nil), packet...):
			default:
			}
			return nil
		},
		gateway, pub, false,
	)
	f.mgr.SetActiveSourcesHook(func(addrs []netip.Addr) {
		f.activeMu.Lock()
		f.active = append(f.active, append([]netip.Addr(nil), addrs...))
		f.activeMu.Unlock()
	})
	f.mgr.SetState(1, []*proto.OverlayClientBinding{{
		PeerId: []byte(device), UserId: 7, DeviceId: 11,
		VirtualIp: f.vip.String(), Networks: []uint64{100},
	}})
	return f
}

func (f *authFixture) auth(t *testing.T, userID uint64, grants ...*proto.OverlaySessionGrant) *proto.OverlaySessionAuthorization {
	t.Helper()
	now := time.Now()
	auth := &proto.OverlaySessionAuthorization{
		Version:        sessionauth.Version,
		SessionTag:     f.tag[:],
		UserId:         userID,
		DeviceId:       11,
		PeerId:         []byte(f.device),
		GatewayPeerId:  []byte(f.gateway),
		VirtualIp:      f.vip.String(),
		PolicyRevision: 1,
		IssuedAt:       now.Add(-time.Second).Unix(),
		ExpiresAt:      now.Add(time.Minute).Unix(),
		Grants:         grants,
	}
	if err := sessionauth.Sign(f.signer, auth); err != nil {
		t.Fatal(err)
	}
	return auth
}

func (f *authFixture) stream(t *testing.T) (*testSessionStream, net.Conn) {
	t.Helper()
	server, client := net.Pipe()
	return &testSessionStream{Conn: server, peerID: f.device, relayed: true}, client
}

func TestSessionOpenRejectsDirectWhenDisabled(t *testing.T) {
	f := newAuthFixture(t)
	stream, conn := f.stream(t)
	defer conn.Close()
	stream.relayed = false

	f.mgr.open(stream)

	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("direct stream was not rejected while direct mode is disabled")
	}
}

func TestSessionOpenAcceptsDirectWhenEnabled(t *testing.T) {
	f := newAuthFixture(t)
	stream, conn := f.stream(t)
	defer conn.Close()
	stream.relayed = false
	f.mgr.directEnabled = true
	auth := f.auth(t, 7)
	body, err := sessionauth.Encode(auth)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = overlaydata.WriteSessionFrame(conn, overlaydata.TypeSessionAuth, f.tag, body)
	}()

	f.mgr.open(stream)

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		f.mgr.mu.RLock()
		session := f.mgr.byPeer[f.device]
		f.mgr.mu.RUnlock()
		if session != nil {
			session.close("test")
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("direct session was not accepted")
}

func writeAuth(t *testing.T, conn net.Conn, tag [sessionauth.TagSize]byte, auth *proto.OverlaySessionAuthorization) {
	t.Helper()
	body, err := sessionauth.Encode(auth)
	if err != nil {
		t.Fatal(err)
	}
	if err := overlaydata.WriteSessionFrame(conn, overlaydata.TypeSessionAuth, tag, body); err != nil {
		t.Fatal(err)
	}
}

func testIPv4Packet(src, dst string, protocolName byte, dstPort uint16) []byte {
	packet := make([]byte, 28)
	packet[0] = 0x45
	packet[2], packet[3] = 0, 28
	packet[8] = 64
	packet[9] = protocolName
	srcAddr := netip.MustParseAddr(src).As4()
	dstAddr := netip.MustParseAddr(dst).As4()
	copy(packet[12:16], srcAddr[:])
	copy(packet[16:20], dstAddr[:])
	if protocolName == 6 || protocolName == 17 {
		packet[22], packet[23] = byte(dstPort>>8), byte(dstPort)
	}
	return packet
}

func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestSessionOpenRejectsUntaggedFirstFrame(t *testing.T) {
	f := newAuthFixture(t)
	server, client := f.stream(t)
	go f.mgr.open(server)
	// The gateway may reset the stream while this write is in flight; the
	// assertion is that no session is created, not that the write succeeds.
	_ = overlaydata.WriteFrame(client, testIPv4Packet("10.240.0.10", "10.241.0.20", 6, 443))
	eventually(t, "stream rejection", func() bool { return f.mgr.Count() == 0 })
}

func TestSessionOpenAuthAndPacketGrants(t *testing.T) {
	f := newAuthFixture(t)
	server, client := f.stream(t)
	go f.mgr.open(server)
	auth := f.auth(t, 7,
		&proto.OverlaySessionGrant{
			AccessGrantId: 3, NetworkUid: 100, DestPrefix: "10.241.0.20/32",
			Protocol: "tcp", Ports: "443", Mode: sessionauth.ModeVirtual,
		},
	)
	writeAuth(t, client, f.tag, auth)
	eventually(t, "published session source", func() bool {
		f.activeMu.Lock()
		defer f.activeMu.Unlock()
		if len(f.active) == 0 {
			return false
		}
		last := f.active[len(f.active)-1]
		return len(last) == 1 && last[0] == f.vip
	})
	if got := f.mgr.Count(); got != 1 {
		t.Fatalf("session count after open = %d, want 1", got)
	}

	if err := overlaydata.WriteSessionFrame(client, overlaydata.TypeIPv4, f.tag,
		testIPv4Packet("10.240.0.10", "10.241.0.20", 6, 443)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.packets:
	case <-time.After(time.Second):
		t.Fatal("granted packet was not written to TUN")
	}

	otherTag, err := sessionauth.NewTag()
	if err != nil {
		t.Fatal(err)
	}
	if err := overlaydata.WriteSessionFrame(client, overlaydata.TypeIPv4, otherTag,
		testIPv4Packet("10.240.0.10", "10.241.0.20", 6, 443)); err != nil {
		t.Fatal(err)
	}
	select {
	case packet := <-f.packets:
		t.Fatalf("wrong-tag packet reached TUN: %x", packet)
	case <-time.After(100 * time.Millisecond):
	}

	if err := overlaydata.WriteSessionFrame(client, overlaydata.TypeIPv4, f.tag,
		testIPv4Packet("10.240.0.10", "10.241.0.20", 6, 8443)); err != nil {
		t.Fatal(err)
	}
	select {
	case packet := <-f.packets:
		t.Fatalf("denied-port packet reached TUN: %x", packet)
	case <-time.After(100 * time.Millisecond):
	}

	returnPacket := testIPv4Packet("10.241.0.20", "10.240.0.10", 6, 443)
	f.mgr.RouteTUN(returnPacket)
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	typ, tag, body, err := overlaydata.ReadSessionFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	if typ != overlaydata.TypeIPv4 || tag != f.tag || string(body) != string(returnPacket) {
		t.Fatalf("return frame = type %d tag %x len %d", typ, tag, len(body))
	}
}

func TestSessionAuthorizationRejectsBindingVIPMismatch(t *testing.T) {
	f := newAuthFixture(t)
	vipA := f.vip
	vipB := netip.MustParseAddr("10.240.0.11")
	f.mgr.SetState(2, []*proto.OverlayClientBinding{{
		PeerId: []byte(f.device), UserId: 7, DeviceId: 11,
		VirtualIp: vipB.String(), Networks: []uint64{100},
	}})
	grant := &proto.OverlaySessionGrant{
		AccessGrantId: 3, NetworkUid: 100, DestPrefix: "10.241.0.20/32",
		Protocol: "tcp", Ports: "443", Mode: sessionauth.ModeVirtual,
	}

	// Establish the legitimate session for the current binding VIP B.
	serverB, clientB := f.stream(t)
	go f.mgr.open(serverB)
	f.vip = vipB
	authB := f.auth(t, 7, grant)
	f.vip = vipA
	writeAuth(t, clientB, f.tag, authB)
	eventually(t, "VIP-B session", func() bool { return f.mgr.Count() == 1 })

	// A still-unexpired authorization for the old VIP A, issued at or before
	// the applied revision, must not open a session or replace the VIP-B one.
	serverA, clientA := f.stream(t)
	go f.mgr.open(serverA)
	writeAuth(t, clientA, f.tag, f.auth(t, 7, grant))
	eventually(t, "stale-VIP authorization rejection", func() bool {
		return metricValue(t, f.mgr.metrics, "tgateway_drops_total", map[string]string{"reason": "session_vip_mismatch"}) == 1
	})
	if got := f.mgr.Count(); got != 1 {
		t.Fatalf("session count after stale-VIP authorization = %d, want 1", got)
	}

	// The original VIP-B session still admits granted traffic.
	if err := overlaydata.WriteSessionFrame(clientB, overlaydata.TypeIPv4, f.tag,
		testIPv4Packet(vipB.String(), "10.241.0.20", 6, 443)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.packets:
	case <-time.After(time.Second):
		t.Fatal("VIP-B session stopped admitting granted packets")
	}
}

func TestSetStateClosesSupersededUser(t *testing.T) {
	f := newAuthFixture(t)
	server, client := f.stream(t)
	go f.mgr.open(server)
	writeAuth(t, client, f.tag, f.auth(t, 7,
		&proto.OverlaySessionGrant{NetworkUid: 100, DestPrefix: "10.241.0.20/32", Protocol: "any", Ports: "any", Mode: sessionauth.ModeVirtual},
	))
	eventually(t, "verified session", func() bool { return f.mgr.Count() == 1 })

	f.mgr.SetState(2, []*proto.OverlayClientBinding{{
		PeerId: []byte(f.device), UserId: 8, DeviceId: 11,
		VirtualIp: f.vip.String(), Networks: []uint64{100},
	}})
	eventually(t, "superseded session close", func() bool { return f.mgr.Count() == 0 })
}

func TestSetStateClosesRemovedNetworkGrant(t *testing.T) {
	f := newAuthFixture(t)
	server, client := f.stream(t)
	go f.mgr.open(server)
	writeAuth(t, client, f.tag, f.auth(t, 7,
		&proto.OverlaySessionGrant{NetworkUid: 100, DestPrefix: "10.241.0.20/32", Protocol: "any", Ports: "any", Mode: sessionauth.ModeVirtual},
	))
	eventually(t, "verified session", func() bool { return f.mgr.Count() == 1 })

	f.mgr.SetState(2, []*proto.OverlayClientBinding{{
		PeerId: []byte(f.device), UserId: 7, DeviceId: 11,
		VirtualIp: f.vip.String(), Networks: []uint64{101},
	}})
	eventually(t, "removed-network session close", func() bool { return f.mgr.Count() == 0 })
}

func TestSessionAuthorizationExpiryClosesStream(t *testing.T) {
	f := newAuthFixture(t)
	server, client := f.stream(t)
	go f.mgr.open(server)
	auth := f.auth(t, 7)
	// Unix-second expiry: this can fire anywhere between two and three
	// seconds from now, so give the timer enough time to run.
	auth.ExpiresAt = time.Now().Add(3 * time.Second).Unix()
	if err := sessionauth.Sign(f.signer, auth); err != nil {
		t.Fatal(err)
	}
	writeAuth(t, client, f.tag, auth)
	eventually(t, "verified session", func() bool { return f.mgr.Count() == 1 })
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) && f.mgr.Count() != 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if f.mgr.Count() != 0 {
		t.Fatal("expired session stayed open")
	}
}
