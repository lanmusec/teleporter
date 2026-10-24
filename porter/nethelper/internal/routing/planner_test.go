package routing

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, mustPrefix(t, s))
	}
	return out
}

func TestNormalizeMergesAndDropsCovered(t *testing.T) {
	got, err := Normalize(prefixes(t,
		"10.0.0.0/9", "10.128.0.0/9", "10.1.0.0/16", "192.168.1.0/24", "192.168.1.0/24",
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.168.1.0/24"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestNormalizeRejectsDefaultAndPool(t *testing.T) {
	for _, raw := range []string{"0.0.0.0/0", "10.0.0.0/7", "198.18.0.0/16"} {
		if _, err := Normalize(prefixes(t, raw)); err == nil {
			t.Errorf("%s should be rejected", raw)
		}
	}
}

func TestBuildPlansEgressRoutes(t *testing.T) {
	plan, err := Build(Input{
		Egress:  prefixes(t, "10.10.0.0/16", "10.20.0.0/16"),
		Local:   prefixes(t, "192.168.1.0/24"),
		TunName: "utun9",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Add) != 2 {
		t.Fatalf("add = %v", plan.Add)
	}
	if len(plan.Conflicts) != 0 || len(plan.Skip) != 0 {
		t.Fatalf("unexpected conflicts: %v %v", plan.Conflicts, plan.Skip)
	}
}

func TestBuildSkipsLocalOverlap(t *testing.T) {
	plan, err := Build(Input{
		Egress: prefixes(t, "10.0.0.0/16"),
		Local:  prefixes(t, "10.0.1.0/24"),
	})
	if err == nil {
		t.Fatal("expected localSubnetOverlap")
	}
	var me *model.Error
	if !errors.As(err, &me) || me.Code != "local_subnet_overlap" {
		t.Fatalf("error = %v", err)
	}
	if len(plan.Skip) != 1 || len(plan.Add) != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestBuildKeepsSomeRoutesWhenOneConflicts(t *testing.T) {
	plan, err := Build(Input{
		Egress:   prefixes(t, "10.10.0.0/16", "10.20.0.0/16"),
		Existing: []ExistingRoute{{Prefix: mustPrefix(t, "10.10.0.0/16"), Iface: "eth0"}},
		TunName:  "utun9",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Add) != 1 || plan.Add[0].String() != "10.20.0.0/16" {
		t.Fatalf("add = %v", plan.Add)
	}
	if len(plan.Conflicts) != 1 {
		t.Fatalf("conflicts = %v", plan.Conflicts)
	}
}

func TestBuildRecognizesOwnedRoutes(t *testing.T) {
	plan, err := Build(Input{
		Egress:   prefixes(t, "10.10.0.0/16"),
		Existing: []ExistingRoute{{Prefix: mustPrefix(t, "10.10.0.0/16"), Iface: "utun9"}},
		TunName:  "utun9",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Add) != 0 || len(plan.Present) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestDifference(t *testing.T) {
	prev := prefixes(t, "10.10.0.0/16", "10.20.0.0/16")
	next := prefixes(t, "10.20.0.0/16", "10.30.0.0/16")
	got := Difference(prev, next)
	if len(got) != 1 || got[0].String() != "10.10.0.0/16" {
		t.Fatalf("difference = %v", got)
	}
}
