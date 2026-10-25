package engine

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/porter/engine/center"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayclient"
)

const (
	testRelayA  = "12D3KooWLDeNDaaWFQUVcZPCbGKtvcZcJ55LG6p1xt1AE1DHQqJi"
	testRelayB  = "12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust"
	testGateway = "12D3KooWJ5T6G8RkG6bTzS9xDLqZf6tf3YxK4z1oP5h8CwXf7PqR"
)

func relayAddr(ip, peerID string) string {
	return "/ip4/" + ip + "/udp/4001/quic-v1/p2p/" + peerID
}

func testGatewayID(t *testing.T) peer.ID {
	t.Helper()
	id, err := peer.Decode(testGateway)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testEndpoint(t *testing.T, relayAddrs ...string) *proto.OverlayGatewayEndpoint {
	t.Helper()
	return &proto.OverlayGatewayEndpoint{
		PeerId:         []byte(testGatewayID(t)),
		Region:         "site-a",
		RelayAddrs:     append([]string(nil), relayAddrs...),
		OverlayEnabled: true,
		ForwardMode:    "nat",
	}
}

func testRoute(prefix string, cands ...*proto.OverlayGatewayEndpoint) *proto.OverlayRoute {
	return &proto.OverlayRoute{VirtualPrefix: prefix, NetworkUid: 7, Candidates: cands}
}

func TestBuildSnapshot(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	rb := relayAddr("203.0.113.8", testRelayB)
	ep := testEndpoint(t, ra, rb)
	snap, err := buildSnapshot("10.240.0.9",
		[]*proto.OverlayRoute{testRoute("10.241.1.0/24", ep)},
		[]*proto.OverlayGatewayEndpoint{ep}, 42, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if snap.vip.String() != "10.240.0.9" || snap.revision != 42 || snap.renew != 30*time.Second {
		t.Fatalf("snapshot = %+v", snap)
	}
	if len(snap.routes) != 1 || snap.routes[0].Gateway.String() != testGateway {
		t.Fatalf("routes = %+v", snap.routes)
	}
	if len(snap.endpoints) != 1 || len(snap.endpoints[0].Candidates) != 2 {
		t.Fatalf("endpoints = %+v", snap.endpoints)
	}
	if got := snap.endpoints[0].Candidates[0].Circuit; !strings.Contains(got, "/p2p-circuit/p2p/"+testGateway) {
		t.Fatalf("circuit = %q", got)
	}
	views := snap.routeViews()
	if len(views) != 1 || views[0].VirtualPrefix != "10.241.1.0/24" || views[0].GatewayPeer != testGateway {
		t.Fatalf("route views = %+v", views)
	}
	gw := snap.gatewayViews()
	if len(gw) != 1 || gw[0].NetworkUID != 7 || len(gw[0].RelayAddrs) != 2 {
		t.Fatalf("gateway views = %+v", gw)
	}
}

func TestBuildSnapshotFallsBackToGatewayRelays(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	cand := testEndpoint(t)
	cand.RelayAddrs = nil
	full := testEndpoint(t, ra)
	snap, err := buildSnapshot("10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", cand)},
		[]*proto.OverlayGatewayEndpoint{full}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.endpoints[0].Candidates) != 1 {
		t.Fatalf("candidates = %+v", snap.endpoints[0].Candidates)
	}
	if snap.renew != 30*time.Second {
		t.Fatalf("default renew = %s", snap.renew)
	}
}

func TestBuildSnapshotRejects(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	ep := testEndpoint(t, ra)
	cases := []struct {
		name string
		vip  string
		rts  []*proto.OverlayRoute
		gws  []*proto.OverlayGatewayEndpoint
		want string
	}{
		{"bad vip", "not-an-ip", nil, nil, "virtual IP"},
		{"ipv6 vip", "fd00::1", nil, nil, "virtual IP"},
		{"bad route", "10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/33", ep)}, []*proto.OverlayGatewayEndpoint{ep}, "prefix"},
		{"ipv6 route", "10.240.0.9", []*proto.OverlayRoute{testRoute("fd00::/64", ep)}, []*proto.OverlayGatewayEndpoint{ep}, "prefix"},
		{"no candidate", "10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24")}, nil, "no relay-only"},
		{"no relay addr", "10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", testEndpoint(t))}, nil, "no relay-only"},
		{"overlay disabled", "10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", func() *proto.OverlayGatewayEndpoint {
			e := testEndpoint(t, ra)
			e.OverlayEnabled = false
			return e
		}())}, nil, "no relay-only"},
		{"bad forward mode", "10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", func() *proto.OverlayGatewayEndpoint {
			e := testEndpoint(t, ra)
			e.ForwardMode = "transparent"
			return e
		}())}, nil, "forward mode"},
		{"overlap", "10.240.0.9", []*proto.OverlayRoute{
			testRoute("10.241.0.0/16", ep), testRoute("10.241.1.0/24", ep),
		}, []*proto.OverlayGatewayEndpoint{ep}, "overlap"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, err := buildSnapshot(tt.vip, tt.rts, tt.gws, 0, time.Second)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("buildSnapshot = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestSnapshotCompare(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	ep := testEndpoint(t, ra)
	mk := func(rev uint64) *centerSnapshot {
		s, err := buildSnapshot("10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", ep)},
			[]*proto.OverlayGatewayEndpoint{ep}, rev, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := mk(1), mk(2)
	if !sameDataTopology(a, b) || !sameCaptureTopology(a, b) {
		t.Fatal("revision-only change should preserve topology")
	}
	if snapshotEqual(a, b) {
		t.Fatal("revision change should not compare equal")
	}
	b.routes[0].Prefix = mustPrefix(t, "10.242.0.0/16")
	if sameDataTopology(a, b) {
		t.Fatal("route change should change topology")
	}
	if sameDataTopology(nil, a) {
		t.Fatal("nil snapshot cannot match")
	}
}

func TestClassifyFatal(t *testing.T) {
	cases := []struct {
		err   error
		fatal bool
		state string
	}{
		{&overlayclient.ProtocolError{Code: proto.OverlayError_CODE_DEVICE_REVOKED, Message: "revoked"}, true, StateUnauthorized},
		{&overlayclient.ProtocolError{Code: proto.OverlayError_CODE_NO_CAPACITY, Message: "full"}, true, StateError},
		{&overlayclient.ProtocolError{Code: proto.OverlayError_CODE_INTERNAL, Message: "oops"}, false, ""},
		{&center.Error{Code: "CODE_DEVICE_REVOKED"}, true, StateUnauthorized},
		{&center.Error{Code: "CODE_CREDENTIAL_EXPIRED"}, true, StateUnauthorized},
		{&center.Error{Code: "CODE_RATE_LIMITED"}, false, ""},
	}
	for _, tt := range cases {
		fatal, state, _ := classifyFatal(tt.err)
		if fatal != tt.fatal || state != tt.state {
			t.Fatalf("classifyFatal(%v) = %v,%q want %v,%q", tt.err, fatal, state, tt.fatal, tt.state)
		}
	}
}

func TestHeartbeatInterval(t *testing.T) {
	if got := heartbeatInterval(0); got != 15*time.Second {
		t.Fatalf("default = %s", got)
	}
	if got := heartbeatInterval(30); got != 15*time.Second {
		t.Fatalf("30s = %s", got)
	}
	if got := heartbeatInterval(1); got != 500*time.Millisecond {
		t.Fatalf("1s = %s", got)
	}
}

func mustPrefix(t *testing.T, raw string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRelayCandidateBuilder(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	ep := testEndpoint(t, ra)
	snap, err := buildSnapshot("10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", ep)},
		[]*proto.OverlayGatewayEndpoint{ep}, 0, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if snap.endpoints[0].ID != testGatewayID(t) {
		t.Fatalf("gateway = %s", snap.endpoints[0].ID)
	}
}
