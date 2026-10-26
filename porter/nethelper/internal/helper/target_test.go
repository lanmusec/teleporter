package helper

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

func testTargetRoutes(t *testing.T) []netip.Prefix {
	t.Helper()
	return []netip.Prefix{netip.MustParsePrefix("10.241.1.0/24")}
}

func TestParseTargetPlans(t *testing.T) {
	vip := netip.MustParseAddr("10.240.0.9")
	plans, err := parseTargetPlans(testTargetRoutes(t), vip, []helperapi.TargetRoutePlan{
		{TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "192.168.1.10"},
		{TargetID: 2, NetworkUID: 7, VirtualAddress: "10.241.1.91", PreferVirtual: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 2 || !plans[0].hasReal || plans[0].real != netip.MustParseAddr("192.168.1.10") ||
		plans[0].virtual != netip.MustParseAddr("10.241.1.90") || plans[1].hasReal || !plans[1].preferVirtual {
		t.Fatalf("plans = %+v", plans)
	}
}

func TestParseTargetPlansRejects(t *testing.T) {
	vip := netip.MustParseAddr("10.240.0.9")
	tests := []struct {
		name string
		plan helperapi.TargetRoutePlan
	}{
		{name: "missing id", plan: helperapi.TargetRoutePlan{NetworkUID: 7, VirtualAddress: "10.241.1.90"}},
		{name: "invalid virtual", plan: helperapi.TargetRoutePlan{TargetID: 1, NetworkUID: 7, VirtualAddress: "fd00::1"}},
		{name: "virtual is vip", plan: helperapi.TargetRoutePlan{TargetID: 1, NetworkUID: 7, VirtualAddress: vip.String()}},
		{name: "virtual outside routes", plan: helperapi.TargetRoutePlan{TargetID: 1, NetworkUID: 7, VirtualAddress: "10.242.0.10"}},
		{name: "real inside overlay", plan: helperapi.TargetRoutePlan{
			TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "10.241.1.10",
		}},
		{name: "real loopback", plan: helperapi.TargetRoutePlan{
			TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "127.0.0.1",
		}},
		{name: "real invalid", plan: helperapi.TargetRoutePlan{
			TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90", RealAddress: "not-an-ip",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseTargetPlans(testTargetRoutes(t), vip, []helperapi.TargetRoutePlan{tc.plan}); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestParseTargetPlansRejectsDuplicates(t *testing.T) {
	vip := netip.MustParseAddr("10.240.0.9")
	// The same target key twice.
	if _, err := parseTargetPlans(testTargetRoutes(t), vip, []helperapi.TargetRoutePlan{
		{TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90"},
		{TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.91"},
	}); err == nil {
		t.Fatal("duplicate target key accepted")
	}
	// Two targets sharing one virtual address.
	if _, err := parseTargetPlans(testTargetRoutes(t), vip, []helperapi.TargetRoutePlan{
		{TargetID: 1, NetworkUID: 7, VirtualAddress: "10.241.1.90"},
		{TargetID: 2, NetworkUID: 7, VirtualAddress: "10.241.1.90"},
	}); err == nil {
		t.Fatal("duplicate virtual address accepted")
	}
}

func TestParseTargetPlansLimit(t *testing.T) {
	plans := make([]helperapi.TargetRoutePlan, maxTargetRoutes+1)
	if _, err := parseTargetPlans(testTargetRoutes(t), netip.MustParseAddr("10.240.0.9"), plans); err == nil {
		t.Fatal("target limit not enforced")
	}
}

func TestChooseTargetRoutes(t *testing.T) {
	real := netip.MustParseAddr("192.168.1.10")
	other := netip.MustParseAddr("192.168.2.10")
	conflictAddr := netip.MustParseAddr("192.168.3.10")
	plans := []targetPlan{
		{id: 1, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.90"), real: real, hasReal: true},
		{id: 2, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.91"), real: other, hasReal: true, preferVirtual: true},
		{id: 3, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.92")},
		{id: 4, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.93"), real: conflictAddr, hasReal: true},
		{id: 5, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.94"), real: conflictAddr, hasReal: true},
		{id: 6, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.95"), real: netip.MustParseAddr("192.168.4.10"), hasReal: true},
	}
	probes := 0
	choices, err := chooseTargetRoutes(plans, func(addr netip.Addr) (bool, error) {
		probes++
		switch addr {
		case netip.MustParseAddr("192.168.1.10"),
			netip.MustParseAddr("10.241.1.91"),
			netip.MustParseAddr("10.241.1.92"),
			netip.MustParseAddr("10.241.1.93"),
			netip.MustParseAddr("10.241.1.94"),
			netip.MustParseAddr("10.241.1.95"):
			return false, nil
		case netip.MustParseAddr("192.168.4.10"):
			return true, nil
		default:
			t.Fatalf("unexpected probe %s", addr)
			return false, nil
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(choices) != len(plans) || probes != 7 {
		t.Fatalf("choices = %d, probes = %d", len(choices), probes)
	}
	want := []helperapi.TargetRouteResult{
		{TargetID: 1, NetworkUID: 7, AccessAddress: "192.168.1.10", AccessMode: helperapi.AccessModeReal, RouteState: helperapi.RouteStateActive},
		{TargetID: 2, NetworkUID: 7, AccessAddress: "10.241.1.91", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateActive},
		{TargetID: 3, NetworkUID: 7, AccessAddress: "10.241.1.92", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback, Reason: "real_address_unavailable"},
		{TargetID: 4, NetworkUID: 7, AccessAddress: "10.241.1.93", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback, Reason: "duplicate_real"},
		{TargetID: 5, NetworkUID: 7, AccessAddress: "10.241.1.94", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback, Reason: "duplicate_real"},
		{TargetID: 6, NetworkUID: 7, AccessAddress: "10.241.1.95", AccessMode: helperapi.AccessModeVirtual, RouteState: helperapi.RouteStateFallback, Reason: "local_route_conflict"},
	}
	for i := range want {
		if choices[i].result != want[i] {
			t.Fatalf("choice[%d] = %+v, want %+v", i, choices[i].result, want[i])
		}
	}
	installed := installAddrs(choices)
	if len(installed) != 1 || installed[0] != real {
		t.Fatalf("installed = %v", installed)
	}
}

func TestChooseTargetRoutesVirtualConflict(t *testing.T) {
	plans := []targetPlan{
		{id: 1, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.90"), preferVirtual: true},
		{id: 2, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.91"),
			real: netip.MustParseAddr("192.168.1.10"), hasReal: true},
	}
	choices, err := chooseTargetRoutes(plans, func(netip.Addr) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	for i, choice := range choices {
		if choice.result.RouteState != helperapi.RouteStateUnavailable ||
			choice.result.Reason != "virtual_route_conflict" ||
			choice.result.AccessMode != helperapi.AccessModeVirtual || choice.hasInstall {
			t.Fatalf("choice[%d] = %+v", i, choice)
		}
	}
}

func TestChooseTargetRoutesProbeError(t *testing.T) {
	probeErr := errors.New("probe failed")
	_, err := chooseTargetRoutes([]targetPlan{{
		id: 1, networkUID: 7, virtual: netip.MustParseAddr("10.241.1.90"),
		real: netip.MustParseAddr("192.168.1.10"), hasReal: true,
	}}, func(netip.Addr) (bool, error) { return false, probeErr })
	if !errors.Is(err, probeErr) {
		t.Fatalf("err = %v", err)
	}
}
