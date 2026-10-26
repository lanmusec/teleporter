package engine

import (
	"net/netip"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/helperapi"
)

func testAccessGrantRoute(t *testing.T) []routeEntry {
	t.Helper()
	return []routeEntry{{
		Prefix: netip.MustParsePrefix("10.241.1.0/24"), NetworkUID: 7, Gateway: testGatewayID(t),
	}}
}

func TestBuildAccessGrantViewsAccessSelection(t *testing.T) {
	owner := []byte(testGatewayID(t))
	raw := []*proto.OverlayAccessGrant{
		{Id: 1, NetworkUid: 7, Name: "real", VirtualAddress: "10.241.1.90",
			RealAddress: "192.168.1.10", AccessMode: helperapi.AccessModeReal,
			GatewayPeerId: owner, Region: "site-a"},
		{Id: 2, NetworkUid: 7, Name: "no real", VirtualAddress: "10.241.1.91",
			AccessMode: helperapi.AccessModeReal, GatewayPeerId: owner},
		{Id: 3, NetworkUid: 7, Name: "dup a", VirtualAddress: "10.241.1.92",
			RealAddress: "192.168.2.10", AccessMode: helperapi.AccessModeReal, GatewayPeerId: owner},
		{Id: 4, NetworkUid: 7, Name: "dup b", VirtualAddress: "10.241.1.93",
			RealAddress: "192.168.2.10", AccessMode: helperapi.AccessModeReal, GatewayPeerId: owner},
		{Id: 5, NetworkUid: 7, Name: "other owner", VirtualAddress: "10.241.1.94",
			RealAddress: "192.168.3.10", AccessMode: helperapi.AccessModeReal,
			GatewayPeerId: []byte(testRelayA)},
		{Id: 6, NetworkUid: 7, Name: "conflict", VirtualAddress: "10.241.1.95",
			RealAddress: "192.168.4.10", AccessMode: helperapi.AccessModeReal,
			GatewayPeerId: owner, Conflict: true},
		{Id: 7, NetworkUid: 7, Name: "unavailable", VirtualAddress: "10.241.1.96",
			RealAddress: "192.168.5.10", AccessMode: helperapi.AccessModeReal,
			GatewayPeerId: owner, UnavailableReason: "access_grant_acl_missing"},
	}
	views := buildAccessGrantViews(raw, testAccessGrantRoute(t))
	if len(views) != 6 {
		t.Fatalf("views = %+v", views)
	}
	byID := make(map[uint64]AccessGrantView, len(views))
	for _, view := range views {
		byID[view.ID] = view
	}
	if v := byID[1]; v.AccessMode != helperapi.AccessModeReal || v.AccessAddress != "192.168.1.10" ||
		v.RealAddress != "192.168.1.10" || v.GatewayPeer != testGateway || v.Region != "site-a" {
		t.Fatalf("real view = %+v", v)
	}
	if v := byID[2]; v.AccessMode != helperapi.AccessModeVirtual || v.AccessAddress != "10.241.1.91" || v.RealAddress != "" {
		t.Fatalf("virtual view = %+v", v)
	}
	for _, id := range []uint64{3, 4} {
		if v := byID[id]; v.AccessMode != helperapi.AccessModeVirtual || !v.Conflict ||
			v.AccessAddress != v.VirtualAddress || v.RealAddress != "192.168.2.10" {
			t.Fatalf("duplicate real view %d = %+v", id, v)
		}
	}
	if v := byID[6]; v.AccessMode != helperapi.AccessModeVirtual || !v.Conflict {
		t.Fatalf("conflict view = %+v", v)
	}
	if v := byID[7]; v.AccessMode != helperapi.AccessModeVirtual || v.Reason != "access_grant_acl_missing" {
		t.Fatalf("unavailable view = %+v", v)
	}
	if _, ok := byID[5]; ok {
		t.Fatal("access grant with a non-owning gateway was accepted")
	}
}

func TestBuildAccessGrantViewsHonorsRegionOwnerMismatch(t *testing.T) {
	raw := []*proto.OverlayAccessGrant{{
		Id: 1, NetworkUid: 7, Name: "bad owner", VirtualAddress: "10.241.1.90",
		GatewayPeerId: []byte(testRelayA),
	}}
	if views := buildAccessGrantViews(raw, testAccessGrantRoute(t)); len(views) != 0 {
		t.Fatalf("views = %+v", views)
	}
}

func TestAccessGrantRoutePlans(t *testing.T) {
	views := []AccessGrantView{
		{ID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "192.168.1.10",
			AccessMode: helperapi.AccessModeReal},
		{ID: 2, NetworkUID: 7, VirtualAddress: "10.241.1.91", RealAddress: "192.168.1.11",
			AccessMode: helperapi.AccessModeVirtual},
	}
	plans := accessGrantRoutePlans(views)
	if len(plans) != 2 {
		t.Fatalf("plans = %+v", plans)
	}
	if plans[0].PreferVirtual || plans[0].RealAddress != "192.168.1.10" || plans[0].VirtualAddress != "10.241.1.90" {
		t.Fatalf("real plan = %+v", plans[0])
	}
	if !plans[1].PreferVirtual || plans[1].RealAddress != "" {
		t.Fatalf("virtual plan = %+v", plans[1])
	}
}

func TestValidateAccessGrantResults(t *testing.T) {
	plans := []helperapi.AccessGrantRoutePlan{
		{AccessGrantID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", PreferVirtual: true},
		{AccessGrantID: 2, NetworkUID: 7, VirtualAddress: "10.241.1.91", RealAddress: "192.168.1.10"},
	}
	valid := []helperapi.AccessGrantRouteResult{
		{AccessGrantID: 1, NetworkUID: 7, AccessAddress: "10.241.1.90", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateActive},
		{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "192.168.1.10", AccessMode: helperapi.AccessModeReal, RouteState: helperapi.RouteStateActive},
	}
	if err := validateAccessGrantResults(plans, valid, true); err != nil {
		t.Fatal(err)
	}
	fallback := append([]helperapi.AccessGrantRouteResult(nil), valid...)
	fallback[1] = helperapi.AccessGrantRouteResult{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "10.241.1.91",
		AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback, Reason: "local_route_conflict"}
	if err := validateAccessGrantResults(plans, fallback, true); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		results []helperapi.AccessGrantRouteResult
		strict  bool
	}{
		{name: "unknown access grant", results: []helperapi.AccessGrantRouteResult{valid[0], valid[1],
			{AccessGrantID: 3, NetworkUID: 7, AccessAddress: "10.241.1.92", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateActive}}, strict: true},
		{name: "duplicate result", results: []helperapi.AccessGrantRouteResult{valid[0], valid[1], valid[0]}, strict: true},
		{name: "missing result", results: []helperapi.AccessGrantRouteResult{valid[0]}, strict: true},
		{name: "unplanned real", results: []helperapi.AccessGrantRouteResult{valid[0],
			{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "192.168.1.99", AccessMode: helperapi.AccessModeReal, RouteState: helperapi.RouteStateActive}}, strict: true},
		{name: "real not recommended", results: []helperapi.AccessGrantRouteResult{valid[0],
			{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "192.168.1.10", AccessMode: helperapi.AccessModeReal, RouteState: helperapi.RouteStateFallback}}, strict: true},
		{name: "virtual without fallback", results: []helperapi.AccessGrantRouteResult{valid[0],
			{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "10.241.1.91", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateActive}}, strict: true},
		{name: "virtual wrong address", results: []helperapi.AccessGrantRouteResult{
			{AccessGrantID: 1, NetworkUID: 7, AccessAddress: "10.241.1.99", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateActive},
			valid[1]}, strict: true},
		{name: "invalid mode", results: []helperapi.AccessGrantRouteResult{valid[0],
			{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "192.168.1.10", AccessMode: "other", RouteState: helperapi.RouteStateActive}}, strict: true},
		{name: "invalid state", results: []helperapi.AccessGrantRouteResult{valid[0],
			{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "192.168.1.10", AccessMode: helperapi.AccessModeReal, RouteState: "bogus"}}, strict: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateAccessGrantResults(plans, tc.results, tc.strict); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if err := validateAccessGrantResults(plans, []helperapi.AccessGrantRouteResult{valid[0]}, false); err != nil {
		t.Fatalf("non-strict partial result rejected: %v", err)
	}
}

func TestSynthesizeVirtualResults(t *testing.T) {
	views := []AccessGrantView{
		{ID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", AccessMode: helperapi.AccessModeReal},
		{ID: 2, NetworkUID: 7, VirtualAddress: "10.241.1.91", AccessMode: helperapi.AccessModeVirtual},
	}
	results := synthesizeVirtualResults(views, "helper_unsupported")
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].AccessMode != helperapi.AccessModeVirtual || results[0].AccessAddress != "10.241.1.90" ||
		results[0].RouteState != helperapi.RouteStateFallback || results[0].Reason != "helper_unsupported" {
		t.Fatalf("real result = %+v", results[0])
	}
	if results[1].RouteState != helperapi.RouteStateActive || results[1].Reason != "" {
		t.Fatalf("virtual result = %+v", results[1])
	}
}

func TestOverlayAccessGrantViews(t *testing.T) {
	views := []AccessGrantView{{
		ID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "192.168.1.10",
		AccessAddress: "192.168.1.10", AccessMode: helperapi.AccessModeReal, RouteState: "pending",
	}}
	got := overlayAccessGrantViews(views, []helperapi.AccessGrantRouteResult{{
		AccessGrantID: 1, NetworkUID: 7, AccessAddress: "10.241.1.90",
		AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback,
		Reason: "local_route_conflict",
	}})
	if got[0].AccessMode != helperapi.AccessModeVirtual || got[0].AccessAddress != "10.241.1.90" ||
		got[0].RouteState != helperapi.RouteStateFallback || got[0].Reason != "local_route_conflict" {
		t.Fatalf("overlaid = %+v", got[0])
	}
	if views[0].AccessMode != helperapi.AccessModeReal {
		t.Fatal("input views mutated")
	}
}

func TestActiveAccessGrantRoutes(t *testing.T) {
	views := []AccessGrantView{
		{ID: 1, NetworkUID: 7, GatewayPeer: testGateway, RealAddress: "192.168.1.10"},
		{ID: 2, NetworkUID: 7, GatewayPeer: testGateway, RealAddress: "192.168.1.11"},
	}
	results := []helperapi.AccessGrantRouteResult{
		{AccessGrantID: 1, NetworkUID: 7, AccessAddress: "192.168.1.10", AccessMode: helperapi.AccessModeReal, RouteState: helperapi.RouteStateActive},
		{AccessGrantID: 2, NetworkUID: 7, AccessAddress: "10.241.1.91", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateActive},
	}
	routes := activeAccessGrantRoutes(views, results)
	if len(routes) != 1 || routes[0].Addr != netip.MustParseAddr("192.168.1.10") ||
		routes[0].GatewayPeer.String() != testGateway {
		t.Fatalf("routes = %+v", routes)
	}
}

func TestLookupRoutePrefersExactAccessGrant(t *testing.T) {
	gwA := testGatewayID(t)
	gwB := mustPeer(t, testRelayA)
	dp := &dataPlane{
		routes: []routeEntry{{Prefix: netip.MustParsePrefix("10.241.1.0/24"), NetworkUID: 7, Gateway: gwA}},
		accessGrants: []accessGrantRoute{{
			Addr: netip.MustParseAddr("192.168.1.10"), GatewayPeer: gwB,
		}},
	}
	route, ok := dp.lookupRoute(netip.MustParseAddr("192.168.1.10"))
	if !ok || route.Gateway != gwB || route.Prefix.Bits() != 32 {
		t.Fatalf("access-grant route = %+v, ok = %v", route, ok)
	}
	route, ok = dp.lookupRoute(netip.MustParseAddr("10.241.1.90"))
	if !ok || route.Gateway != gwA || route.Prefix.String() != "10.241.1.0/24" {
		t.Fatalf("base route = %+v, ok = %v", route, ok)
	}
	if _, ok := dp.lookupRoute(netip.MustParseAddr("192.168.2.10")); ok {
		t.Fatal("unowned real address routable")
	}
}

func mustPeer(t *testing.T, raw string) peer.ID {
	t.Helper()
	id, err := peer.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAccessGrantRouteCounts(t *testing.T) {
	accessGrants := []AccessGrantView{
		{ID: 1, RouteState: helperapi.RouteStateActive, AccessMode: helperapi.AccessModeReal},
		{ID: 2, RouteState: helperapi.RouteStateActive, AccessMode: helperapi.AccessModeVirtual},
		{ID: 3, RouteState: helperapi.RouteStateFallback, AccessMode: helperapi.AccessModeVirtual, Conflict: true},
		{ID: 4, RouteState: helperapi.RouteStateUnavailable, AccessMode: helperapi.AccessModeVirtual},
		{ID: 5, RouteState: "pending", AccessMode: helperapi.AccessModeReal, Conflict: true},
	}
	realRoutes, virtualRoutes, fallbacks, failures, conflicts := accessGrantRouteCounts(accessGrants)
	if realRoutes != 1 || virtualRoutes != 1 || fallbacks != 1 || failures != 1 || conflicts != 2 {
		t.Fatalf("counts = real %d virtual %d fallback %d failure %d conflict %d, want 1/1/1/1/2",
			realRoutes, virtualRoutes, fallbacks, failures, conflicts)
	}
}
