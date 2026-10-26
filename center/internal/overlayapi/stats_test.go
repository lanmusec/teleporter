package overlayapi

import (
	"testing"
	"time"
)

func TestStatsSitesConflictsTargetsAndExpiry(t *testing.T) {
	clock := time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	controller := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return clock })
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	gwC := snapshotPeerID(t)
	registerSite(t, controller, network, gwA, "a", nil, "192.168.1.0/24")
	registerSite(t, controller, network, gwB, "b", nil, "192.168.1.0/24")
	registerSite(t, controller, network, gwC, "c", nil, "192.168.2.0/24")
	joinTestClient(t, controller, network, 7)

	if _, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("a-nas", "192.168.1.10/32", gwA.String()),
		testTarget("b-nas", "192.168.1.20/32", gwB.String()),
		testTarget("c-nas", "192.168.2.10/32", gwC.String()),
	}); err != nil {
		t.Fatalf("ReplaceNetworkTargets: %v", err)
	}

	stats := controller.Stats(clock.Add(-10 * time.Second))
	if stats.Networks != 1 || stats.Clients != 1 || stats.Sites != 3 || stats.OnlineSites != 3 {
		t.Fatalf("site stats = %+v", stats)
	}
	if stats.ConflictGroups != 1 || stats.ConflictPrefixes != 2 {
		t.Fatalf("conflict stats = %+v", stats)
	}
	if stats.Targets != 3 || stats.UnmappableTargets != 0 {
		t.Fatalf("target stats = %+v", stats)
	}
	if stats.Revision != controller.Revision() {
		t.Fatalf("stats revision = %d, want %d", stats.Revision, controller.Revision())
	}

	// Advancing past the lease cutoff marks sites offline without removing
	// them; their targets stay mapped until the sweeper actually expires them.
	clock = clock.Add(20 * time.Second)
	stats = controller.Stats(clock.Add(-10 * time.Second))
	if stats.Sites != 3 || stats.OnlineSites != 0 || stats.UnmappableTargets != 0 {
		t.Fatalf("offline stats = %+v", stats)
	}

	expired := controller.ExpireGateways(clock.Add(-10 * time.Second))
	if len(expired) != 3 {
		t.Fatalf("expired = %+v", expired)
	}
	stats = controller.Stats(clock.Add(-10 * time.Second))
	if stats.Sites != 0 || stats.OnlineSites != 0 {
		t.Fatalf("expired site stats = %+v", stats)
	}
	if stats.Targets != 3 || stats.UnmappableTargets != 3 {
		t.Fatalf("expired target stats = %+v", stats)
	}
	if stats.ConflictGroups != 0 || stats.ConflictPrefixes != 0 {
		t.Fatalf("expired conflict stats = %+v", stats)
	}
}
