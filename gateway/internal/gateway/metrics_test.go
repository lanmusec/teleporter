package gateway

import (
	"errors"
	"testing"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
)

func TestGatewayDropsACLMetrics(t *testing.T) {
	m := newGatewayMetrics()
	families, err := m.registry.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	removed := map[string]bool{
		"tgateway_acl_rules":                                  true,
		"tgateway_access_grant_acl_hits_total":                true,
		"tgateway_access_grant_acl_counter_read_errors_total": true,
	}
	for _, family := range families {
		if removed[family.GetName()] {
			t.Fatalf("metric %s must be removed", family.GetName())
		}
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
