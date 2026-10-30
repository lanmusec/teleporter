package engine

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/porter/engine/center"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/overlayclient"
	"github.com/lanmusec/teleporter/shared/sessionauth"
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
		DisplayName:    "Edge Gateway",
	}
}

func testPeerBytes(t *testing.T, raw string) []byte {
	t.Helper()
	id, err := peer.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(id)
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
		[]*proto.OverlayGatewayEndpoint{ep}, nil, 42, 30*time.Second)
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
	if len(views) != 1 || views[0].VirtualPrefix != "10.241.1.0/24" || views[0].GatewayPeer != testGateway ||
		views[0].GatewayDisplayName != "Edge Gateway" {
		t.Fatalf("route views = %+v", views)
	}
	gw := snap.gatewayViews()
	if len(gw) != 1 || gw[0].NetworkUID != 7 || len(gw[0].RelayAddrs) != 2 ||
		gw[0].DisplayName != "Edge Gateway" {
		t.Fatalf("gateway views = %+v", gw)
	}
}

func TestSnapshotRelayDisplayNames(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	rb := relayAddr("203.0.113.8", testRelayB)
	ep := testEndpoint(t, ra, rb)
	snap, err := buildSnapshot("10.240.0.9",
		[]*proto.OverlayRoute{testRoute("10.241.1.0/24", ep)},
		[]*proto.OverlayGatewayEndpoint{ep}, nil, 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	snap.relayNames = relayNamesFromProto([]*proto.OverlayRelay{
		{PeerId: testPeerBytes(t, testRelayA), DisplayName: "  Tokyo Relay  "},
		{PeerId: testPeerBytes(t, testRelayB), DisplayName: "Osaka Relay"},
	})
	names := snap.relayNamesByAddr()
	if names[ra] != "Tokyo Relay" || names[rb] != "Osaka Relay" || len(names) != 2 {
		t.Fatalf("relay names by address = %+v", names)
	}
	if relayNamesFromProto(nil) != nil ||
		relayNamesFromProto([]*proto.OverlayRelay{{DisplayName: "empty peer"}}) != nil {
		t.Fatal("invalid relay names should be ignored")
	}
}

func TestBuildSnapshotAccessGrants(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	ep := testEndpoint(t, ra)
	accessGrants := []*proto.OverlayAccessGrant{
		{Id: 3, NetworkUid: 7, Name: "  NAS  ", VirtualAddress: "10.241.1.90"},
		{Id: 4, NetworkUid: 7, Name: "", VirtualAddress: "10.241.1.91"},
		{Id: 5, NetworkUid: 7, Name: "duplicate", VirtualAddress: "10.241.1.90"},
		{Id: 6, NetworkUid: 7, Name: "outside", VirtualAddress: "10.242.0.10"},
		{Id: 7, NetworkUid: 8, Name: "other network", VirtualAddress: "10.241.1.92"},
		{Id: 8, NetworkUid: 7, Name: "bad address", VirtualAddress: "not-an-ip"},
		{Id: 9, NetworkUid: 7, Name: "v6", VirtualAddress: "fd00::1"},
	}
	snap, err := buildSnapshot("10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", ep)},
		[]*proto.OverlayGatewayEndpoint{ep}, accessGrants, 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := []AccessGrantView{
		{ID: 3, Name: "NAS", VirtualAddress: "10.241.1.90", AccessAddress: "10.241.1.90",
			AccessMode: helperapi.AccessModeVirtual, NetworkUID: 7, GatewayPeer: testGateway,
			RouteState: "pending"},
		{ID: 4, Name: "Accessible resource #4", VirtualAddress: "10.241.1.91", AccessAddress: "10.241.1.91",
			AccessMode: helperapi.AccessModeVirtual, NetworkUID: 7, GatewayPeer: testGateway,
			RouteState: "pending"},
	}
	if len(snap.accessGrants) != len(want) {
		t.Fatalf("access grants = %+v, want %+v", snap.accessGrants, want)
	}
	for i := range want {
		if snap.accessGrants[i] != want[i] {
			t.Fatalf("access grants[%d] = %+v, want %+v", i, snap.accessGrants[i], want[i])
		}
	}
	if views := snap.accessGrantViews(); len(views) != len(want) || views[0] != want[0] {
		t.Fatalf("access-grant views = %+v", views)
	}
}

func TestBuildSnapshotFallsBackToGatewayRelays(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	cand := testEndpoint(t)
	cand.RelayAddrs = nil
	full := testEndpoint(t, ra)
	snap, err := buildSnapshot("10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", cand)},
		[]*proto.OverlayGatewayEndpoint{full}, nil, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.endpoints[0].Candidates) != 1 {
		t.Fatalf("candidates = %+v", snap.endpoints[0].Candidates)
	}
	if snap.endpoints[0].DisplayName != "Edge Gateway" {
		t.Fatalf("fallback gateway name = %q", snap.endpoints[0].DisplayName)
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
			_, err := buildSnapshot(tt.vip, tt.rts, tt.gws, nil, 0, time.Second)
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
			[]*proto.OverlayGatewayEndpoint{ep}, nil, rev, 30*time.Second)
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
	c := mk(1)
	c.accessGrants = []AccessGrantView{{ID: 1, Name: "NAS", VirtualAddress: "10.241.1.90", NetworkUID: 7}}
	if snapshotEqual(a, c) {
		t.Fatal("access-grant change should not compare equal")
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
		{&overlayclient.ProtocolError{Code: proto.OverlayError_CODE_SESSION_SUPERSEDED, Message: "replaced"}, true, StateUnauthorized},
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
		[]*proto.OverlayGatewayEndpoint{ep}, nil, 0, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if snap.endpoints[0].ID != testGatewayID(t) {
		t.Fatalf("gateway = %s", snap.endpoints[0].ID)
	}
}

func testSessionAuth(t *testing.T, tag [sessionauth.TagSize]byte) *proto.OverlaySessionAuthorization {
	t.Helper()
	return &proto.OverlaySessionAuthorization{
		Version:       sessionauth.Version,
		SessionTag:    append([]byte(nil), tag[:]...),
		GatewayPeerId: []byte(testGatewayID(t)),
	}
}

func TestApplySessionState(t *testing.T) {
	ra := relayAddr("203.0.113.7", testRelayA)
	ep := testEndpoint(t, ra)
	snap, err := buildSnapshot("10.240.0.9", []*proto.OverlayRoute{testRoute("10.241.1.0/24", ep)},
		[]*proto.OverlayGatewayEndpoint{ep}, nil, 7, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tag := [sessionauth.TagSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	auth := testSessionAuth(t, tag)
	if err := applySessionState(snap, tag[:], []*proto.OverlaySessionAuthorization{auth}); err != nil {
		t.Fatalf("applySessionState: %v", err)
	}
	if snap.sessionTag != tag {
		t.Fatalf("session tag = %x", snap.sessionTag)
	}
	if len(snap.sessionAuthorizations) != 1 {
		t.Fatalf("authorizations = %d", len(snap.sessionAuthorizations))
	}
	if got := snap.sessionAuthorizations[testGatewayID(t)]; got == nil || !bytes.Equal(got.GetSessionTag(), tag[:]) {
		t.Fatalf("gateway authorization = %+v", got)
	}
}

func TestApplySessionStateRejectsMalformed(t *testing.T) {
	tag := [sessionauth.TagSize]byte{1}
	good := testSessionAuth(t, tag)
	otherGateway := func() *proto.OverlaySessionAuthorization {
		a := testSessionAuth(t, tag)
		a.GatewayPeerId = []byte("not-a-peer-id")
		return a
	}
	wrongTag := testSessionAuth(t, tag)
	wrongTag.SessionTag = []byte{9, 9}
	badVersion := testSessionAuth(t, tag)
	badVersion.Version = 0
	cases := []struct {
		name string
		tag  []byte
		raw  []*proto.OverlaySessionAuthorization
		want string
	}{
		{"short tag", tag[:15], []*proto.OverlaySessionAuthorization{good}, "session_tag"},
		{"nil authorization", tag[:], []*proto.OverlaySessionAuthorization{nil}, "nil"},
		{"bad gateway", tag[:], []*proto.OverlaySessionAuthorization{otherGateway()}, "gateway_peer_id"},
		{"duplicate gateway", tag[:], []*proto.OverlaySessionAuthorization{good, testSessionAuth(t, tag)}, "duplicate"},
		{"embedded tag", tag[:], []*proto.OverlaySessionAuthorization{wrongTag}, "session_tag"},
		{"version", tag[:], []*proto.OverlaySessionAuthorization{badVersion}, "version"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			snap := &centerSnapshot{}
			err := applySessionState(snap, tt.tag, tt.raw)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("applySessionState = %v, want %q", err, tt.want)
			}
			if len(snap.sessionAuthorizations) != 0 || snap.sessionTag != ([sessionauth.TagSize]byte{}) {
				t.Fatalf("failed apply mutated snapshot: %+v", snap)
			}
		})
	}
}

func TestStaleSnapshot(t *testing.T) {
	prev := &centerSnapshot{tagEpoch: 2}
	if !staleSnapshot(prev, &centerSnapshot{tagEpoch: 1}) {
		t.Fatal("older tag epoch must be stale")
	}
	if staleSnapshot(prev, &centerSnapshot{tagEpoch: 2}) {
		t.Fatal("same tag epoch is current")
	}
	if staleSnapshot(nil, &centerSnapshot{tagEpoch: 1}) {
		t.Fatal("no previous snapshot cannot be stale")
	}
}

func TestClassifyFatalSessionSuperseded(t *testing.T) {
	err := &overlayclient.ProtocolError{
		Code: proto.OverlayError_CODE_SESSION_SUPERSEDED, Message: "replaced",
	}
	fatal, state, msg := classifyFatal(err)
	if !fatal || state != StateUnauthorized || msg != "replaced" {
		t.Fatalf("classifyFatal = %v,%q,%q", fatal, state, msg)
	}
	code, mapped := mapCenterError(err)
	if code != "session_superseded" || !strings.Contains(mapped, "session") {
		t.Fatalf("mapCenterError = %q,%q", code, mapped)
	}
	if got := fatalErrorCode(err); got != "session_superseded" {
		t.Fatalf("fatalErrorCode = %q, want session_superseded", got)
	}
}

func TestStaleSupersede(t *testing.T) {
	oldTag := [sessionauth.TagSize]byte{0x01}
	newTag := [sessionauth.TagSize]byte{0x02}
	s := &session{log: testPumpLogger()}
	superseded := &overlayclient.ProtocolError{
		Code: proto.OverlayError_CODE_SESSION_SUPERSEDED, Message: "replaced",
	}
	s.current = &centerSnapshot{sessionTag: oldTag, tagEpoch: 1}
	s.tagEpoch = 1
	if s.staleSupersede(superseded, sessionRequest{tag: oldTag, epoch: 1}) {
		t.Fatal("supersede for the current tag/epoch must stay fatal")
	}
	// A rejoin is in flight: the center may have minted the new tag while the
	// engine's join() has not advanced the epoch yet.
	s.rejoinActive = true
	if !s.staleSupersede(superseded, sessionRequest{tag: oldTag, epoch: 1}) {
		t.Fatal("supersede while a rejoin is in flight must be ignored")
	}
	s.rejoinActive = false
	// A failed rejoin clears the marker, so the same response is fatal again.
	if s.staleSupersede(superseded, sessionRequest{tag: oldTag, epoch: 1}) {
		t.Fatal("supersede after a failed rejoin must stay fatal")
	}
	// A rejoin advanced the session epoch but its snapshot is still queued.
	s.tagEpoch = 2
	if !s.staleSupersede(superseded, sessionRequest{tag: oldTag, epoch: 1}) {
		t.Fatal("supersede for a replaced epoch must be ignored")
	}
	// The rejoin snapshot has been applied.
	s.current = &centerSnapshot{sessionTag: newTag, tagEpoch: 2}
	if !s.staleSupersede(superseded, sessionRequest{tag: oldTag, epoch: 1}) {
		t.Fatal("supersede for the previous tag must be ignored")
	}
	if s.staleSupersede(superseded, sessionRequest{tag: newTag, epoch: 2}) {
		t.Fatal("supersede for the new tag/epoch must stay fatal")
	}
	internal := &overlayclient.ProtocolError{Code: proto.OverlayError_CODE_INTERNAL, Message: "oops"}
	if s.staleSupersede(internal, sessionRequest{tag: oldTag, epoch: 1}) {
		t.Fatal("non-supersede errors must be classified normally")
	}
}
