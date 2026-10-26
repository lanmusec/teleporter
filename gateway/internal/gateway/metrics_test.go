package gateway

import (
	"errors"
	"testing"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
)

func TestObserveAccessGrantACLHitsDeltasAndResets(t *testing.T) {
	m := newGatewayMetrics()
	m.observeAccessGrantACLHits([]datapath.AccessGrantACLHit{
		{Mode: datapath.SiteModeReal, Action: "allow", Packets: 10},
		{Mode: datapath.SiteModeVirtual, Action: "deny", Packets: 4},
		{Mode: "bogus", Action: "allow", Packets: 99},
		{Mode: datapath.SiteModeReal, Action: "bogus", Packets: 99},
	})
	if got := metricValue(t, m, "tgateway_access_grant_acl_hits_total", map[string]string{"mode": datapath.SiteModeReal, "action": "allow"}); got != 10 {
		t.Fatalf("real allow after first read = %v, want 10", got)
	}
	if got := metricValue(t, m, "tgateway_access_grant_acl_hits_total", map[string]string{"mode": datapath.SiteModeVirtual, "action": "deny"}); got != 4 {
		t.Fatalf("virtual deny after first read = %v, want 4", got)
	}
	if got := metricValue(t, m, "tgateway_access_grant_acl_hits_total", map[string]string{"mode": datapath.SiteModeVirtual, "action": "allow"}); got != 0 {
		t.Fatalf("unseen class = %v, want 0", got)
	}

	// Unchanged absolute counters add no delta.
	m.observeAccessGrantACLHits([]datapath.AccessGrantACLHit{
		{Mode: datapath.SiteModeReal, Action: "allow", Packets: 10},
		{Mode: datapath.SiteModeVirtual, Action: "deny", Packets: 4},
	})
	if got := metricValue(t, m, "tgateway_access_grant_acl_hits_total", map[string]string{"mode": datapath.SiteModeReal, "action": "allow"}); got != 10 {
		t.Fatalf("real allow after unchanged read = %v, want 10", got)
	}

	// Growth adds the difference; a decrease is a chain rebuild and adds the
	// new absolute value.
	m.observeAccessGrantACLHits([]datapath.AccessGrantACLHit{
		{Mode: datapath.SiteModeReal, Action: "allow", Packets: 15},
		{Mode: datapath.SiteModeVirtual, Action: "deny", Packets: 2},
	})
	if got := metricValue(t, m, "tgateway_access_grant_acl_hits_total", map[string]string{"mode": datapath.SiteModeReal, "action": "allow"}); got != 15 {
		t.Fatalf("real allow after growth = %v, want 15", got)
	}
	if got := metricValue(t, m, "tgateway_access_grant_acl_hits_total", map[string]string{"mode": datapath.SiteModeVirtual, "action": "deny"}); got != 6 {
		t.Fatalf("virtual deny after reset = %v, want 6", got)
	}

	// A class absent from a read restarts from zero.
	m.observeAccessGrantACLHits(nil)
	m.observeAccessGrantACLHits([]datapath.AccessGrantACLHit{
		{Mode: datapath.SiteModeVirtual, Action: "deny", Packets: 3},
	})
	if got := metricValue(t, m, "tgateway_access_grant_acl_hits_total", map[string]string{"mode": datapath.SiteModeVirtual, "action": "deny"}); got != 9 {
		t.Fatalf("virtual deny after gap = %v, want 9", got)
	}
}

func TestDatapathApplyErrorStages(t *testing.T) {
	m := newGatewayMetrics()
	m.datapathApplyError(errors.New("bad mapping"))
	m.datapathApplyError(&datapath.ApplyError{Stage: datapath.StageNft, Err: errors.New("nft")})
	m.datapathApplyError(&datapath.ApplyError{Stage: datapath.StageRoute, Err: errors.New("route")})
	m.datapathApplyError(&datapath.ApplyError{Stage: "unknown", Err: errors.New("unknown")})

	for stage, want := range map[string]float64{
		string(datapath.StageValidation): 1,
		string(datapath.StageNft):        1,
		string(datapath.StageRoute):      1,
		"other":                          1,
	} {
		if got := metricValue(t, m, "tgateway_datapath_apply_errors_total", map[string]string{"stage": stage}); got != want {
			t.Fatalf("stage %s = %v, want %v", stage, got, want)
		}
	}
}
