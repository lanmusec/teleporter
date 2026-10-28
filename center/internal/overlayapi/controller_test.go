package overlayapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
)

// testPeerID derives a stable, valid peer ID from a test name. Signed session
// authorizations are keyed by real libp2p peer IDs, so tests cannot use
// arbitrary strings as identities.
func testPeerID(t *testing.T, name string) peer.ID {
	t.Helper()
	sum := sha256.Sum256([]byte(name))
	priv, _, err := crypto.GenerateEd25519Key(bytes.NewReader(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newTestController(t *testing.T, clientPool string) *Controller {
	t.Helper()
	return newTestControllerWithACL(t, clientPool, nil)
}

func newTestControllerWithACL(t *testing.T, clientPool string, acl []*protocol.OverlayAclRule) *Controller {
	t.Helper()
	return newTestControllerWithClock(t, clientPool, acl, nil)
}

func newTestControllerWithClock(t *testing.T, clientPool string, acl []*protocol.OverlayAclRule, now func() time.Time) *Controller {
	t.Helper()
	pools, err := overlay.NewPools(
		netip.MustParsePrefix("10.240.0.0/12"),
		netip.MustParsePrefix(clientPool),
		netip.MustParsePrefix("10.241.0.0/16"),
		[]netip.Prefix{netip.MustParsePrefix("10.240.255.0/24")},
	)
	if err != nil {
		t.Fatalf("NewPools: %v", err)
	}
	signer, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	controller, err := New(Options{
		Pools: pools, RenewInterval: 10 * time.Second, ACL: acl, Now: now, Signer: signer,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return controller
}

func registerGateway(t *testing.T, controller *Controller, network uint64, gateway peer.ID, realPrefixes ...string) *protocol.OverlayGatewayRegisterResponse {
	t.Helper()
	resp, err := controller.RegisterGateway(gateway, &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(gateway),
		NetworkUid:     network,
		Region:         "test-region",
		Addrs:          []string{"/ip4/127.0.0.1/udp/4001/quic-v1"},
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   realPrefixes,
		OverlayEnabled: true,
		ForwardMode:    "nat",
	})
	if err != nil {
		t.Fatalf("RegisterGateway(%d): %v", network, err)
	}
	return resp
}

func requireCode(t *testing.T, err *Error, code protocol.OverlayError_Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %v, got nil", code)
	}
	if err.Code != code {
		t.Fatalf("error code = %v, want %v (%s)", err.Code, code, err.Message)
	}
}

func TestGatewayMappingsAndStableClientJoin(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	b := registerGateway(t, controller, 100, testPeerID(t, "gateway-b"), "192.168.31.0/24")
	c := registerGateway(t, controller, 101, testPeerID(t, "gateway-c"), "192.168.31.0/24")
	if len(b.Prefixes) != 1 || len(c.Prefixes) != 1 {
		t.Fatalf("prefixes: b=%v c=%v", b.Prefixes, c.Prefixes)
	}
	if b.Prefixes[0].VirtualPrefix == c.Prefixes[0].VirtualPrefix {
		t.Fatalf("overlapping real prefixes got the same virtual prefix %s", b.Prefixes[0].VirtualPrefix)
	}

	real := netip.MustParsePrefix("192.168.31.0/24")
	virtualB := netip.MustParsePrefix(b.Prefixes[0].VirtualPrefix)
	mapped, err := overlay.MapAddr(netip.MustParseAddr("192.168.31.80"), real, virtualB)
	if err != nil {
		t.Fatalf("MapAddr: %v", err)
	}
	unmapped, err := overlay.UnmapAddr(mapped, virtualB, real)
	if err != nil || unmapped.String() != "192.168.31.80" {
		t.Fatalf("UnmapAddr = %s, %v", unmapped, err)
	}

	identity := Identity{DeviceID: 42, UserID: 1, PeerID: testPeerID(t, "device-42"), Networks: []uint64{100, 101}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{
		Networks: []uint64{100, 101},
		Posture:  &protocol.OverlayPosture{Os: "linux"},
	})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	if join.VirtualIp == "" {
		t.Fatal("Join returned no virtual IP")
	}
	if len(join.Routes) != 2 {
		t.Fatalf("routes = %d, want 2", len(join.Routes))
	}
	if len(join.Gateways) != 2 {
		t.Fatalf("gateways = %d, want 2", len(join.Gateways))
	}
	if len(join.Acl) != 2 {
		t.Fatalf("acl = %d, want 2", len(join.Acl))
	}
	if join.Gateways[0].RelayAddrs[0] != "/ip4/127.0.0.1/udp/4002/quic-v1" {
		t.Fatalf("relay addrs = %v", join.Gateways[0].RelayAddrs)
	}
	vip := join.VirtualIp
	revision := join.PolicyRevision

	again, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100, 101}})
	if oerr != nil {
		t.Fatalf("rejoin: %v", oerr)
	}
	if again.VirtualIp != vip {
		t.Fatalf("virtual IP changed on rejoin: %s -> %s", vip, again.VirtualIp)
	}
	if again.PolicyRevision != revision {
		t.Fatalf("revision changed on idempotent rejoin: %d -> %d", revision, again.PolicyRevision)
	}
	tag := again.GetSessionTag()

	syncResp, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{
		SinceRevision: revision,
		SessionTag:    tag,
	})
	if oerr != nil {
		t.Fatalf("Sync: %v", oerr)
	}
	if syncResp.VirtualIp != vip || syncResp.PolicyRevision != revision || len(syncResp.Routes) != 2 {
		t.Fatalf("unexpected sync snapshot: %+v", syncResp)
	}

	beat, oerr := controller.Heartbeat(identity, &protocol.OverlayHeartbeatRequest{
		GatewayPeerId: []byte(testPeerID(t, "gateway-b")),
		Relay:         "relay-b",
		SessionTag:    tag,
	})
	if oerr != nil {
		t.Fatalf("Heartbeat: %v", oerr)
	}
	if beat.PolicyRevision != revision {
		t.Fatalf("heartbeat bumped revision: %d -> %d", revision, beat.PolicyRevision)
	}

	audit, oerr := controller.Audit(identity, &protocol.OverlayAuditRequest{
		Events: []*protocol.OverlayAuditEvent{
			{Action: "connect", DeviceId: 42, NetworkUid: 100},
			{Action: "connect", DeviceId: 43, NetworkUid: 100},
			{Action: "connect", DeviceId: 42, NetworkUid: 102},
			{Action: "connect"},
		},
	})
	if oerr != nil {
		t.Fatalf("Audit: %v", oerr)
	}
	if audit.Accepted != 2 {
		t.Fatalf("audit accepted = %d, want 2", audit.Accepted)
	}
	if got := controller.AuditEvents(); len(got) != 2 || got[1].DeviceId != 42 {
		t.Fatalf("unexpected audit events: %+v", got)
	}

	syncB, oerr := controller.GatewaySync(testPeerID(t, "gateway-b"), &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(testPeerID(t, "gateway-b")),
		NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync B: %v", oerr)
	}
	if len(syncB.Clients) != 1 || syncB.Clients[0].VirtualIp != vip ||
		peer.ID(syncB.Clients[0].PeerId) != testPeerID(t, "device-42") ||
		len(syncB.Prefixes) != 1 {
		t.Fatalf("unexpected gateway B sync: %+v", syncB)
	}
	syncC, oerr := controller.GatewaySync(testPeerID(t, "gateway-c"), &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(testPeerID(t, "gateway-c")),
		NetworkUid: 101,
	})
	if oerr != nil || len(syncC.Clients) != 1 || syncC.Clients[0].VirtualIp != vip {
		t.Fatalf("unexpected gateway C sync: %+v, %v", syncC, oerr)
	}
	_, oerr = controller.GatewaySync(testPeerID(t, "gateway-c"), &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(testPeerID(t, "gateway-c")),
		NetworkUid: 100,
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_NETWORK_FORBIDDEN)

	expired := controller.ExpireClients(time.Now().Add(time.Hour))
	if len(expired) != 1 || expired[0] != 42 {
		t.Fatalf("expired clients = %v, want [42]", expired)
	}
	if _, _, ok := controller.ClientBinding(42); ok {
		t.Fatal("expired client binding still exists")
	}
	syncAfter, oerr := controller.GatewaySync(testPeerID(t, "gateway-b"), &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(testPeerID(t, "gateway-b")),
		NetworkUid: 100,
	})
	if oerr != nil || len(syncAfter.Clients) != 0 {
		t.Fatalf("expired client still synced: %+v, %v", syncAfter, oerr)
	}

	_, oerr = controller.Join(Identity{DeviceID: 42, UserID: 1, PeerID: testPeerID(t, "device-42"), Networks: []uint64{100}}, &protocol.OverlayJoinRequest{
		Networks: []uint64{101},
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_NETWORK_FORBIDDEN)
}

func TestHeartbeatRenewsClientLease(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	clock := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	controller.now = func() time.Time { return clock }

	registerGateway(t, controller, 100, testPeerID(t, "gateway-b"), "192.168.31.0/24")
	identity := Identity{DeviceID: 7, UserID: 1, PeerID: testPeerID(t, "device-7"), Networks: []uint64{100}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	vip := join.VirtualIp
	tag := join.GetSessionTag()

	// A heartbeat after the TTL window renews the lease: a cutoff of t0+3s is
	// older than the t0+8s heartbeat and must not expire the binding.
	clock = clock.Add(8 * time.Second)
	beat, oerr := controller.Heartbeat(identity, &protocol.OverlayHeartbeatRequest{SessionTag: tag})
	if oerr != nil {
		t.Fatalf("Heartbeat: %v", oerr)
	}
	if beat.RenewIntervalSec != 10 {
		t.Fatalf("renew interval = %d, want 10", beat.RenewIntervalSec)
	}
	if expired := controller.ExpireClients(clock.Add(-5 * time.Second)); len(expired) != 0 {
		t.Fatalf("leased client expired after heartbeat: %v", expired)
	}
	if _, _, ok := controller.ClientBinding(identity.DeviceID); !ok {
		t.Fatal("client binding missing after heartbeat")
	}

	// Without another heartbeat the binding expires once lastSeen falls beyond
	// the TTL, and the gateway snapshot stops advertising it.
	clock = clock.Add(10 * time.Second)
	expired := controller.ExpireClients(clock.Add(-5 * time.Second))
	if len(expired) != 1 || expired[0] != identity.DeviceID {
		t.Fatalf("expired = %v, want [%d]", expired, identity.DeviceID)
	}
	_, oerr = controller.Heartbeat(identity, &protocol.OverlayHeartbeatRequest{SessionTag: tag})
	requireCode(t, oerr, protocol.OverlayError_CODE_LEASE_EXPIRED)
	syncResp, oerr := controller.GatewaySync(testPeerID(t, "gateway-b"), &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(testPeerID(t, "gateway-b")),
		NetworkUid: 100,
	})
	if oerr != nil || len(syncResp.Clients) != 0 {
		t.Fatalf("expired client still synced: %+v, %v", syncResp, oerr)
	}

	// Expiry releases the VIP; the same device gets it back on rejoin.
	rejoin, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("rejoin: %v", oerr)
	}
	if rejoin.VirtualIp != vip {
		t.Fatalf("rejoin VIP = %s, want released %s", rejoin.VirtualIp, vip)
	}
}

func TestHeartbeatDoesNotMovePeerBinding(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := testPeerID(t, "gateway-b")
	registerGateway(t, controller, 100, gateway, "192.168.31.0/24")
	identity := Identity{DeviceID: 11, UserID: 1, PeerID: testPeerID(t, "device-peer-1"), Networks: []uint64{100}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	// Bindings are keyed by PeerID: a different peer cannot take over the
	// binding through a heartbeat. It has no binding, so it is told to join.
	newIdentity := Identity{DeviceID: 11, UserID: 1, PeerID: testPeerID(t, "device-peer-2"), Networks: []uint64{100}}
	_, oerr = controller.Heartbeat(newIdentity, &protocol.OverlayHeartbeatRequest{
		SessionTag: join.GetSessionTag(),
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_LEASE_EXPIRED)
	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(gateway),
		NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	if len(syncResp.Clients) != 1 || peer.ID(syncResp.Clients[0].GetPeerId()) != testPeerID(t, "device-peer-1") ||
		syncResp.Clients[0].GetVirtualIp() != join.VirtualIp {
		t.Fatalf("gateway binding changed by foreign heartbeat: %+v", syncResp.Clients)
	}
}

func TestMissingBindingReturnsLeaseExpired(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	registerGateway(t, controller, 100, testPeerID(t, "gateway-b"), "192.168.31.0/24")
	identity := Identity{DeviceID: 7, UserID: 3, PeerID: testPeerID(t, "device-7"), Networks: []uint64{100}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	tag := join.GetSessionTag()

	// Losing the binding must surface as an expired lease so the engine can
	// re-join, not as an authentication failure that forces a re-login.
	if !controller.ReleaseDevice(identity.DeviceID) {
		t.Fatal("ReleaseDevice = false")
	}
	_, oerr = controller.Sync(identity, &protocol.OverlaySyncRequest{SessionTag: tag})
	requireCode(t, oerr, protocol.OverlayError_CODE_LEASE_EXPIRED)
	_, oerr = controller.Heartbeat(identity, &protocol.OverlayHeartbeatRequest{SessionTag: tag})
	requireCode(t, oerr, protocol.OverlayError_CODE_LEASE_EXPIRED)
	if controller.SessionStatus(identity.UserID, identity.DeviceID) {
		t.Fatal("sync/heartbeat adopted a session after binding removal")
	}

	// Re-joining is the only recovery and mints a fresh tag and binding.
	rejoin, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("rejoin: %v", oerr)
	}
	if bytes.Equal(tag, rejoin.GetSessionTag()) {
		t.Fatal("rejoin reused the old session tag")
	}
	if _, _, ok := controller.ClientBinding(identity.DeviceID); !ok {
		t.Fatal("binding missing after rejoin")
	}
}

func gatewayWithAccessGrant(t *testing.T, controller *Controller, network uint64, gateway peer.ID, target string) {
	t.Helper()
	req := &protocol.OverlayGatewayRegisterRequest{
		PeerId:               []byte(gateway),
		NetworkUid:           network,
		RelayAddrs:           []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:         []string{"192.168.31.0/24"},
		OverlayEnabled:       true,
		AllowedRealAddresses: []string{target},
	}
	if _, oerr := controller.RegisterGateway(gateway, req); oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}
}

func hasRule(rules []*protocol.OverlayAclRule, dest, protoName, ports, action string) bool {
	for _, rule := range rules {
		if rule.GetDestPrefix() == dest && rule.GetProtocol() == protoName &&
			rule.GetPorts() == ports && rule.GetAction() == action {
			return true
		}
	}
	return false
}

func TestReplaceNetworkACL(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := testPeerID(t, "gateway-b")
	gatewayWithAccessGrant(t, controller, 100, gateway, "192.168.31.80")

	baseline, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil || !hasRule(baseline.Acl, "10.241.0.80/32", "any", "any", "allow") {
		t.Fatalf("baseline auto ACL missing: %+v, %v", baseline, oerr)
	}

	rules := []*protocol.OverlayAclRule{
		{
			DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32",
			Protocol: "tcp", Ports: "443", Action: "allow", Enabled: true,
		},
		{
			DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32",
			Protocol: "tcp", Ports: "22", Action: "deny", Enabled: true,
		},
	}
	saved, revision, err := controller.ReplaceNetworkACL(100, rules)
	if err != nil {
		t.Fatalf("ReplaceNetworkACL: %v", err)
	}
	if len(saved) != 2 || revision != controller.Revision() || saved[0].GetId() == 0 ||
		saved[0].GetRevision() != revision {
		t.Fatalf("saved ACL = %+v revision=%d", saved, revision)
	}
	list := controller.ListNetworkACL(100)
	if len(list) != 2 || !hasRule(list, "10.241.0.80/32", "tcp", "443", "allow") ||
		!hasRule(list, "10.241.0.80/32", "tcp", "22", "deny") {
		t.Fatalf("list ACL = %+v", list)
	}
	if len(controller.ListNetworkACL(101)) != 0 {
		t.Fatalf("network 101 has rules: %+v", controller.ListNetworkACL(101))
	}
	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	if hasRule(syncResp.Acl, "10.241.0.80/32", "any", "any", "allow") {
		t.Fatalf("auto allow survived admin ACL: %+v", syncResp.Acl)
	}
	if !hasRule(syncResp.Acl, "10.241.0.80/32", "tcp", "443", "allow") ||
		!hasRule(syncResp.Acl, "10.241.0.80/32", "tcp", "22", "deny") {
		t.Fatalf("gateway admin ACL missing: %+v", syncResp.Acl)
	}

	// Validation failures do not mutate state or revision.
	revBeforeInvalid := controller.Revision()
	if _, _, err := controller.ReplaceNetworkACL(100, []*protocol.OverlayAclRule{{
		DestPrefix: "10.241.0.80/32", Protocol: "sctp", Action: "allow", Enabled: true,
	}}); err == nil {
		t.Fatal("invalid ACL accepted")
	}
	if controller.Revision() != revBeforeInvalid || len(controller.ListNetworkACL(100)) != 2 {
		t.Fatal("invalid ACL mutated state")
	}

	if _, _, err := controller.ReplaceNetworkACL(100, nil); err != nil {
		t.Fatalf("clear ACL: %v", err)
	}
	if len(controller.ListNetworkACL(100)) != 0 {
		t.Fatal("ACL not cleared")
	}
	syncResp, oerr = controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil || !hasRule(syncResp.Acl, "10.241.0.80/32", "any", "any", "allow") {
		t.Fatalf("auto ACL not restored after clear: %+v, %v", syncResp, oerr)
	}
}

func TestSnapshotRestoresACL(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := snapshotPeerID(t)
	gatewayWithAccessGrant(t, controller, 100, gateway, "192.168.31.80")
	saved, _, err := controller.ReplaceNetworkACL(100, []*protocol.OverlayAclRule{{
		DestPrefix: "10.241.0.80/32", SrcPrefix: "10.240.0.1/32",
		Protocol: "tcp", Ports: "443", Action: "allow", Enabled: true, Priority: 15,
		NotBefore: 1, NotAfter: 4102444800,
	}})
	if err != nil {
		t.Fatalf("ReplaceNetworkACL: %v", err)
	}
	data, revision, err := controller.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	restored := newTestController(t, "10.240.0.0/16")
	if err := restored.Restore(data); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	list := restored.ListNetworkACL(100)
	if len(list) != 1 || list[0].GetId() != saved[0].GetId() ||
		list[0].GetPriority() != 15 ||
		list[0].GetNotBefore() != 1 || list[0].GetNotAfter() != 4102444800 ||
		!hasRule(list, "10.241.0.80/32", "tcp", "443", "allow") {
		t.Fatalf("restored ACL = %+v", list)
	}
	syncResp, oerr := restored.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil || len(syncResp.Acl) != 1 ||
		!hasRule(syncResp.Acl, "10.241.0.80/32", "tcp", "443", "allow") {
		t.Fatalf("restored gateway ACL = %+v, %v", syncResp, oerr)
	}
	if restored.Revision() != revision {
		t.Fatalf("restored revision = %d, want %d", restored.Revision(), revision)
	}
	// New rules use IDs after the restored max.
	newRules, _, err := restored.ReplaceNetworkACL(100, append(list, &protocol.OverlayAclRule{
		DestPrefix: "10.241.0.80/32", Protocol: "icmp", Action: "allow", Enabled: true,
	}))
	if err != nil {
		t.Fatalf("replace after restore: %v", err)
	}
	if newRules[0].GetId() == saved[0].GetId() || newRules[1].GetId() <= saved[0].GetId() {
		t.Fatalf("rule IDs reused after restore: old=%d new=%+v", saved[0].GetId(), newRules)
	}
}

func TestRemoveNetworkBindingsAndNetwork(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gatewayB := testPeerID(t, "gateway-b")
	gatewayC := testPeerID(t, "gateway-c")
	gatewayD := testPeerID(t, "gateway-d")
	registerGateway(t, controller, 100, gatewayB, "192.168.31.0/24")
	registerGateway(t, controller, 101, gatewayC, "192.168.32.0/24")
	identity := Identity{DeviceID: 7, UserID: 1, PeerID: testPeerID(t, "device-7"), Networks: []uint64{100, 101}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100, 101}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	vip := join.VirtualIp

	affected, revision := controller.RemoveNetworkBindings(100, []uint64{7})
	if len(affected) != 1 || affected[0] != 7 || revision != controller.Revision() {
		t.Fatalf("RemoveNetworkBindings = %v rev=%d", affected, revision)
	}
	if got, _, ok := controller.ClientBinding(7); !ok || got.String() != vip {
		t.Fatalf("binding lost after one-network removal: %s %v", got, ok)
	}
	syncB, _ := controller.GatewaySync(gatewayB, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gatewayB), NetworkUid: 100,
	})
	syncC, _ := controller.GatewaySync(gatewayC, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gatewayC), NetworkUid: 101,
	})
	if len(syncB.Clients) != 0 || len(syncC.Clients) != 1 {
		t.Fatalf("gateway clients after removal: B=%+v C=%+v", syncB.Clients, syncC.Clients)
	}
	revisionBefore := controller.Revision()
	if affected, revision := controller.RemoveNetworkBindings(100, []uint64{7}); len(affected) != 0 ||
		revision != revisionBefore {
		t.Fatalf("idempotent removal = %v rev=%d", affected, revision)
	}

	// Removing the last network releases the VIP.
	controller.RemoveNetworkBindings(101, []uint64{7})
	if _, _, ok := controller.ClientBinding(7); ok {
		t.Fatal("binding survived last-network removal")
	}
	newJoin, oerr := controller.Join(Identity{DeviceID: 8, UserID: 1, PeerID: testPeerID(t, "device-8"), Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("new join: %v", oerr)
	}
	if newJoin.VirtualIp != vip {
		t.Fatalf("released VIP %s not reused, got %s", vip, newJoin.VirtualIp)
	}
	controller.RemoveNetworkBindings(100, []uint64{8})

	// Removing a network frees the gateway segment and drops its clients.
	oldSegment := ""
	syncB, _ = controller.GatewaySync(gatewayB, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gatewayB), NetworkUid: 100,
	})
	if len(syncB.Prefixes) != 1 {
		t.Fatalf("prefixes before network removal: %+v", syncB.Prefixes)
	}
	oldSegment = syncB.Prefixes[0].GetVirtualPrefix()
	clients, gatewayRemoved, revision := controller.RemoveNetwork(100)
	if clients != 0 || !gatewayRemoved || revision != controller.Revision() {
		t.Fatalf("RemoveNetwork = clients=%d gateway=%v rev=%d", clients, gatewayRemoved, revision)
	}
	if _, oerr := controller.GatewaySync(gatewayB, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gatewayB), NetworkUid: 100,
	}); oerr == nil {
		t.Fatal("removed gateway still accepted sync")
	}
	// The freed segment can be allocated to a replacement gateway.
	replacement := registerGateway(t, controller, 102, gatewayD, "192.168.31.0/24")
	if replacement.Prefixes[0].GetVirtualPrefix() != oldSegment {
		t.Fatalf("freed segment %s not reused, got %s", oldSegment, replacement.Prefixes[0].GetVirtualPrefix())
	}
}

func TestRemoveGatewayKeepsClients(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := testPeerID(t, "gateway-b")
	registerGateway(t, controller, 100, gateway, "192.168.31.0/24")
	identity := Identity{DeviceID: 9, UserID: 1, PeerID: testPeerID(t, "device-9"), Networks: []uint64{100}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	if controller.RemoveGateway(100, "other-peer") {
		t.Fatal("RemoveGateway accepted the wrong peer")
	}
	if !controller.RemoveGateway(100, gateway.String()) {
		t.Fatal("RemoveGateway did not remove the registered gateway")
	}
	if _, _, ok := controller.ClientBinding(9); !ok {
		t.Fatal("gateway removal dropped the client binding")
	}
	if _, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	}); oerr == nil {
		t.Fatal("removed gateway still accepted sync")
	}
	replacement := testPeerID(t, "gateway-new")
	resp := registerGateway(t, controller, 100, replacement, "192.168.31.0/24")
	if len(resp.Prefixes) != 1 {
		t.Fatalf("replacement prefixes = %+v", resp.Prefixes)
	}
	syncResp, oerr := controller.GatewaySync(replacement, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(replacement), NetworkUid: 100,
	})
	if oerr != nil || len(syncResp.Clients) != 1 || syncResp.Clients[0].GetVirtualIp() != join.VirtualIp {
		t.Fatalf("replacement gateway clients = %+v, %v", syncResp, oerr)
	}
}

func TestHeartbeatDropsRevokedMembership(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gatewayB := testPeerID(t, "gateway-b")
	gatewayC := testPeerID(t, "gateway-c")
	registerGateway(t, controller, 100, gatewayB, "192.168.31.0/24")
	registerGateway(t, controller, 101, gatewayC, "192.168.32.0/24")
	identity := Identity{DeviceID: 12, UserID: 1, PeerID: testPeerID(t, "device-12"), Networks: []uint64{100, 101}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100, 101}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	reduced := Identity{DeviceID: 12, UserID: 1, PeerID: identity.PeerID, Networks: []uint64{100}}
	if _, oerr := controller.Heartbeat(reduced, &protocol.OverlayHeartbeatRequest{
		SessionTag: join.GetSessionTag(),
	}); oerr != nil {
		t.Fatalf("Heartbeat: %v", oerr)
	}
	syncC, _ := controller.GatewaySync(gatewayC, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gatewayC), NetworkUid: 101,
	})
	if len(syncC.Clients) != 0 {
		t.Fatalf("revoked network still synced: %+v", syncC.Clients)
	}
	none := Identity{DeviceID: 12, UserID: 1, PeerID: identity.PeerID}
	_, oerr = controller.Heartbeat(none, &protocol.OverlayHeartbeatRequest{
		SessionTag: join.GetSessionTag(),
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_NETWORK_FORBIDDEN)
	if _, _, ok := controller.ClientBinding(12); ok {
		t.Fatal("binding survived empty membership")
	}
	newJoin, oerr := controller.Join(Identity{DeviceID: 13, UserID: 1, PeerID: testPeerID(t, "device-13"), Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil || newJoin.VirtualIp != join.VirtualIp {
		t.Fatalf("released VIP not reused: %+v, %v", newJoin, oerr)
	}
}

func TestWaitForRevision(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	revision := controller.Revision()
	done := make(chan uint64, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		done <- controller.WaitForRevision(context.Background(), revision)
	}()
	<-started
	time.Sleep(20 * time.Millisecond)
	if _, _, err := controller.ReplaceNetworkACL(100, nil); err != nil {
		t.Fatalf("ReplaceNetworkACL: %v", err)
	}
	select {
	case got := <-done:
		if got <= revision {
			t.Fatalf("WaitForRevision returned %d, want > %d", got, revision)
		}
	case <-time.After(time.Second):
		t.Fatal("WaitForRevision did not wake on revision change")
	}
	if got := controller.WaitForRevision(context.Background(), revision); got <= revision {
		t.Fatalf("already-new revision = %d, want > %d", got, revision)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	current := controller.Revision()
	if got := controller.WaitForRevision(ctx, current); got != current {
		t.Fatalf("timeout wait = %d, want %d", got, current)
	}
}

func TestACLTimeWindows(t *testing.T) {
	now := time.Unix(1000, 0)
	controller := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return now })
	gateway := testPeerID(t, "gateway-b")
	gatewayWithAccessGrant(t, controller, 100, gateway, "192.168.31.80")
	if _, _, err := controller.ReplaceNetworkACL(100, []*protocol.OverlayAclRule{
		{
			DestPrefix: "10.241.0.80/32", Protocol: "tcp", Ports: "443",
			Action: "allow", Enabled: true, NotBefore: 1000, NotAfter: 1010,
		},
		{
			DestPrefix: "10.241.0.80/32", Protocol: "tcp", Ports: "22",
			Action: "deny", Enabled: true, NotBefore: 1020, NotAfter: 1030,
		},
	}); err != nil {
		t.Fatalf("ReplaceNetworkACL: %v", err)
	}

	syncAt := func(unix int64) []*protocol.OverlayAclRule {
		now = time.Unix(unix, 0)
		resp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
			PeerId: []byte(gateway), NetworkUid: 100,
		})
		if oerr != nil {
			t.Fatalf("GatewaySync at %d: %v", unix, oerr)
		}
		return resp.Acl
	}

	if rules := syncAt(1000); len(rules) != 1 || !hasRule(rules, "10.241.0.80/32", "tcp", "443", "allow") {
		t.Fatalf("ACL at 1000 = %+v, want only active 443 allow", rules)
	}
	if rules := syncAt(1010); len(rules) != 0 {
		t.Fatalf("ACL at 1010 = %+v, want no active rules", rules)
	}
	if rules := syncAt(1020); len(rules) != 1 || !hasRule(rules, "10.241.0.80/32", "tcp", "22", "deny") {
		t.Fatalf("ACL at 1020 = %+v, want only active 22 deny", rules)
	}
	if rules := syncAt(1030); len(rules) != 0 {
		t.Fatalf("ACL at 1030 = %+v, want no active rules", rules)
	}

	now = time.Unix(1000, 0)
	if next, ok := controller.nextACLTransitionLocked(now); !ok || next.Unix() != 1010 {
		t.Fatalf("next transition at 1000 = %v, %v, want 1010", next, ok)
	}
	now = time.Unix(1010, 0)
	if next, ok := controller.nextACLTransitionLocked(now); !ok || next.Unix() != 1020 {
		t.Fatalf("next transition at 1010 = %v, %v, want 1020", next, ok)
	}
	now = time.Unix(1030, 0)
	if next, ok := controller.nextACLTransitionLocked(now); ok {
		t.Fatalf("unexpected transition after expiry: %v", next)
	}
}

func TestWaitForRevisionWakesOnACLTransition(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	now := time.Now()
	notAfter := now.Add(1100 * time.Millisecond).Unix()
	if _, _, err := controller.ReplaceNetworkACL(100, []*protocol.OverlayAclRule{{
		DestPrefix: "10.241.0.80/32",
		Action:     "allow",
		Enabled:    true,
		NotBefore:  now.Unix(),
		NotAfter:   notAfter,
	}}); err != nil {
		t.Fatalf("ReplaceNetworkACL: %v", err)
	}
	since := controller.Revision()
	done := make(chan uint64, 1)
	go func() {
		done <- controller.WaitForRevision(context.Background(), since)
	}()
	select {
	case revision := <-done:
		if revision <= since {
			t.Fatalf("transition wait revision = %d, want > %d", revision, since)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WaitForRevision did not wake on ACL time boundary")
	}
}

func TestGatewayRegistrationValidationAndIdempotency(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	first := registerGateway(t, controller, 100, testPeerID(t, "gateway-b"), "192.168.31.0/24")
	revision := first.PolicyRevision
	second := registerGateway(t, controller, 100, testPeerID(t, "gateway-b"), "192.168.31.0/24")
	if second.PolicyRevision != revision {
		t.Fatalf("idempotent register bumped revision: %d -> %d", revision, second.PolicyRevision)
	}
	if first.Prefixes[0].VirtualPrefix != second.Prefixes[0].VirtualPrefix {
		t.Fatal("idempotent register changed virtual prefix")
	}

	req := &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(testPeerID(t, "gateway-d")),
		NetworkUid:     100,
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"192.168.31.0/24"},
		OverlayEnabled: true,
	}
	_, oerr := controller.RegisterGateway(testPeerID(t, "gateway-d"), req)
	if oerr != nil {
		t.Fatalf("second gateway registration: %v", oerr)
	}

	_, oerr = controller.RegisterGateway(testPeerID(t, "gateway-b"), &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(testPeerID(t, "gateway-x")),
		NetworkUid:     100,
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"192.168.31.0/24"},
		OverlayEnabled: true,
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_INVALID_REQUEST)

	_, oerr = controller.RegisterGateway(testPeerID(t, "gateway-e"), &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(testPeerID(t, "gateway-e")),
		NetworkUid:     102,
		RealPrefixes:   []string{"192.168.31.0/24"},
		OverlayEnabled: true,
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_INVALID_REQUEST)

	_, oerr = controller.RegisterGateway(testPeerID(t, "gateway-e"), &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(testPeerID(t, "gateway-e")),
		NetworkUid:     102,
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"192.168.0.0/16", "192.168.1.0/24"},
		OverlayEnabled: true,
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_INVALID_REQUEST)

	_, oerr = controller.RegisterGateway(testPeerID(t, "gateway-e"), &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(testPeerID(t, "gateway-e")),
		NetworkUid:     102,
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"192.168.31.0/31"},
		OverlayEnabled: true,
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_INVALID_REQUEST)

	_, oerr = controller.RegisterGateway(testPeerID(t, "gateway-e"), &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(testPeerID(t, "gateway-e")),
		NetworkUid:     102,
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"10.240.1.0/24"},
		OverlayEnabled: true,
	})
	requireCode(t, oerr, protocol.OverlayError_CODE_INVALID_REQUEST)
}

func TestClientAddressAllocationAndRelease(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/30")
	registerGateway(t, controller, 100, testPeerID(t, "gateway-b"), "192.168.31.0/24")

	join := func(device uint64) *protocol.OverlayJoinResponse {
		t.Helper()
		resp, oerr := controller.Join(Identity{DeviceID: device, UserID: 1, PeerID: testPeerID(t, "device-"+strconv.FormatUint(device, 10)), Networks: []uint64{100}},
			&protocol.OverlayJoinRequest{Networks: []uint64{100}})
		if oerr != nil {
			t.Fatalf("Join(%d): %v", device, oerr)
		}
		return resp
	}
	first := join(1)
	second := join(2)
	if first.VirtualIp == second.VirtualIp {
		t.Fatalf("two devices got the same virtual IP %s", first.VirtualIp)
	}
	_, oerr := controller.Join(Identity{DeviceID: 3, UserID: 1, PeerID: testPeerID(t, "device-3"), Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}})
	requireCode(t, oerr, protocol.OverlayError_CODE_NO_CAPACITY)

	if !controller.ReleaseDevice(1) {
		t.Fatal("ReleaseDevice(1) = false")
	}
	if controller.ReleaseDevice(1) {
		t.Fatal("releasing a missing device succeeded")
	}
	if _, _, ok := controller.ClientBinding(1); ok {
		t.Fatal("released device still has a binding")
	}
	third := join(3)
	if third.VirtualIp == second.VirtualIp {
		t.Fatal("released address was not reusable")
	}
}

func TestSyncRequiresJoinAndBaseACL(t *testing.T) {
	pools, err := overlay.NewPools(
		netip.MustParsePrefix("10.240.0.0/12"),
		netip.MustParsePrefix("10.240.0.0/16"),
		netip.MustParsePrefix("10.241.0.0/16"),
		[]netip.Prefix{netip.MustParsePrefix("10.240.255.0/24")},
	)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	controller, err := New(Options{
		Pools:  pools,
		Signer: signer,
		ACL: []*protocol.OverlayAclRule{
			{NetworkUid: 100, DestPrefix: "10.0.0.0/8", Protocol: "tcp", Action: "deny", Enabled: true},
			{NetworkUid: 101, DestPrefix: "10.0.0.0/8", Protocol: "tcp", Action: "deny", Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	registerGateway(t, controller, 100, testPeerID(t, "gateway-b"), "192.168.31.0/24")

	_, oerr := controller.Sync(Identity{DeviceID: 7, UserID: 1, PeerID: testPeerID(t, "device-7"), Networks: []uint64{100}}, &protocol.OverlaySyncRequest{})
	requireCode(t, oerr, protocol.OverlayError_CODE_LEASE_EXPIRED)

	join, oerr := controller.Join(Identity{DeviceID: 7, UserID: 1, PeerID: testPeerID(t, "device-7"), Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	if len(join.Acl) != 1 || join.Acl[0].NetworkUid != 100 {
		t.Fatalf("base ACL not filtered: %+v", join.Acl)
	}
	if join.Acl[0].Revision != join.PolicyRevision {
		t.Fatalf("ACL revision %d != policy revision %d", join.Acl[0].Revision, join.PolicyRevision)
	}
}

func TestGatewayAllowedAccessGrantACL(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := testPeerID(t, "gateway-b")
	req := &protocol.OverlayGatewayRegisterRequest{
		PeerId:               []byte(gateway),
		NetworkUid:           100,
		RelayAddrs:           []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:         []string{"192.168.31.0/24"},
		OverlayEnabled:       true,
		AllowedRealAddresses: []string{"192.168.31.80"},
	}
	if _, oerr := controller.RegisterGateway(gateway, req); oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}
	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(gateway),
		NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	found := false
	for _, rule := range syncResp.Acl {
		if rule.GetDestPrefix() == "10.241.0.80/32" && rule.GetAction() == "allow" && rule.GetEnabled() {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("allowed target ACL missing: %+v", syncResp.Acl)
	}

	req.PeerId = []byte(testPeerID(t, "gateway-c"))
	req.NetworkUid = 101
	req.AllowedRealAddresses = []string{"10.0.0.1"}
	_, oerr = controller.RegisterGateway(testPeerID(t, "gateway-c"), req)
	requireCode(t, oerr, protocol.OverlayError_CODE_INVALID_REQUEST)
}

func TestGatewayAdminACLReplacesAccessGrantAllowlist(t *testing.T) {
	controller := newTestControllerWithACL(t, "10.240.0.0/16", []*protocol.OverlayAclRule{
		{
			NetworkUid: 100, SrcPrefix: "10.240.0.1/32", DestPrefix: "10.241.0.80/32",
			Protocol: "tcp", Ports: "443", Action: "allow", Enabled: true,
		},
		{
			NetworkUid: 100, SrcPrefix: "10.240.0.1/32", DestPrefix: "10.241.0.80/32",
			Protocol: "tcp", Ports: "22", Action: "deny", Enabled: true,
		},
	})
	gateway := testPeerID(t, "gateway-b")
	req := &protocol.OverlayGatewayRegisterRequest{
		PeerId:               []byte(gateway),
		NetworkUid:           100,
		RelayAddrs:           []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:         []string{"192.168.31.0/24"},
		OverlayEnabled:       true,
		AllowedRealAddresses: []string{"192.168.31.80", "192.168.31.81"},
	}
	if _, oerr := controller.RegisterGateway(gateway, req); oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}
	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(gateway),
		NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	var auto80, allow443, deny22, auto81 bool
	for _, rule := range syncResp.Acl {
		switch {
		case rule.GetDestPrefix() == "10.241.0.80/32" && rule.GetProtocol() == "any" && rule.GetAction() == "allow":
			auto80 = true
		case rule.GetDestPrefix() == "10.241.0.80/32" && rule.GetProtocol() == "tcp" &&
			rule.GetPorts() == "443" && rule.GetAction() == "allow":
			allow443 = true
		case rule.GetDestPrefix() == "10.241.0.80/32" && rule.GetProtocol() == "tcp" &&
			rule.GetPorts() == "22" && rule.GetAction() == "deny":
			deny22 = true
		case rule.GetDestPrefix() == "10.241.0.81/32" && rule.GetProtocol() == "any" &&
			rule.GetAction() == "allow":
			auto81 = true
		}
	}
	if auto80 {
		t.Fatalf("admin-governed destination still has an any/any allow: %+v", syncResp.Acl)
	}
	if !allow443 || !deny22 {
		t.Fatalf("admin ACL rules missing: %+v", syncResp.Acl)
	}
	if !auto81 {
		t.Fatalf("unadministered destination lost its default allow: %+v", syncResp.Acl)
	}
}

func TestBaseACLValidation(t *testing.T) {
	pools, err := overlay.NewPools(
		netip.MustParsePrefix("10.240.0.0/12"),
		netip.MustParsePrefix("10.240.0.0/16"),
		netip.MustParsePrefix("10.241.0.0/16"),
		[]netip.Prefix{netip.MustParsePrefix("10.240.255.0/24")},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(Options{
		Pools: pools,
		ACL: []*protocol.OverlayAclRule{
			{DestPrefix: "10.241.0.80/32", Protocol: "icmp", Ports: "8", Action: "allow", Enabled: true},
		},
	})
	if err == nil {
		t.Fatal("invalid base ACL was accepted")
	}
}

func TestSessionLastJoinWinsAndTracksIdentity(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return now })
	peerA := testPeerID(t, "peer-a")
	identityA := Identity{DeviceID: 11, UserID: 7, PeerID: peerA, Networks: []uint64{100}}
	identityB := Identity{DeviceID: 11, UserID: 8, PeerID: peerA, Networks: []uint64{100}}

	first, err := c.Join(identityA, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if err != nil {
		t.Fatalf("first join: %v", err)
	}
	if len(first.GetSessionTag()) != 16 || len(first.GetSessionAuthorizations()) != 0 {
		t.Fatalf("first join session fields = %d/%d", len(first.GetSessionTag()), len(first.GetSessionAuthorizations()))
	}
	second, err := c.Join(identityB, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if err != nil {
		t.Fatalf("second join: %v", err)
	}
	if bytes.Equal(first.GetSessionTag(), second.GetSessionTag()) {
		t.Fatal("each Join must mint a new session tag")
	}
	if !c.SessionStatus(8, 11) || c.SessionStatus(7, 11) {
		t.Fatal("only the last joined user/device must be online")
	}
	if vip, _, ok := c.ClientBinding(11); !ok || vip.String() != second.GetVirtualIp() {
		t.Fatalf("binding = %s, %t", vip, ok)
	}

	if _, err := c.Sync(identityA, &protocol.OverlaySyncRequest{
		SessionTag: first.GetSessionTag(),
	}); err == nil || err.Code != protocol.OverlayError_CODE_SESSION_SUPERSEDED {
		t.Fatalf("old tag sync = %v, want superseded", err)
	}
	if _, err := c.Sync(identityB, &protocol.OverlaySyncRequest{
		SessionTag: second.GetSessionTag(),
	}); err != nil {
		t.Fatalf("current tag sync: %v", err)
	}
	if _, err := c.Heartbeat(identityB, &protocol.OverlayHeartbeatRequest{
		SessionTag: second.GetSessionTag(),
	}); err != nil {
		t.Fatalf("current tag heartbeat: %v", err)
	}
	if _, err := c.Heartbeat(identityA, &protocol.OverlayHeartbeatRequest{
		SessionTag: first.GetSessionTag(),
	}); err == nil || err.Code != protocol.OverlayError_CODE_SESSION_SUPERSEDED {
		t.Fatalf("old tag heartbeat = %v, want superseded", err)
	}
	now = now.Add(91 * time.Second)
	if expired := c.ExpireSessions(now); len(expired) != 1 || expired[0] != peerA {
		t.Fatalf("ExpireSessions = %v", expired)
	}
	if c.SessionStatus(8, 11) {
		t.Fatal("expired session must be offline")
	}
	if _, _, ok := c.ClientBinding(11); !ok {
		t.Fatal("binding must survive session expiry for re-join adoption")
	}
	if _, err := c.Heartbeat(identityB, &protocol.OverlayHeartbeatRequest{}); err == nil ||
		err.Code != protocol.OverlayError_CODE_INVALID_REQUEST {
		t.Fatalf("missing tag = %v, want INVALID_REQUEST", err)
	}
	joinAgain, err := c.Join(identityB, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if err != nil || joinAgain.GetVirtualIp() != second.GetVirtualIp() {
		t.Fatalf("rejoin after expiry = %+v, %v", joinAgain, err)
	}
}

func TestGatewaySyncCarriesUserAndPeer(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return now })
	gatewayPeer := testPeerID(t, "gateway-a")
	registerGateway(t, c, 100, gatewayPeer, "172.20.10.0/24")
	if _, err := c.Join(Identity{DeviceID: 11, UserID: 7, PeerID: testPeerID(t, "peer-a"), Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}}); err != nil {
		t.Fatalf("join: %v", err)
	}
	resp, err := c.GatewaySync(gatewayPeer, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gatewayPeer), NetworkUid: 100,
	})
	if err != nil {
		t.Fatalf("GatewaySync: %v", err)
	}
	if len(resp.GetClients()) != 1 {
		t.Fatalf("clients = %d", len(resp.GetClients()))
	}
	binding := resp.GetClients()[0]
	if binding.GetUserId() != 7 || binding.GetDeviceId() != 11 || peer.ID(binding.GetPeerId()) != testPeerID(t, "peer-a") {
		t.Fatalf("binding = %+v", binding)
	}
}
