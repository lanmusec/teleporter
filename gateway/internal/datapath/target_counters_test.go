package datapath

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/lanmusec/teleporter/gateway/internal/acl"
	proto "github.com/lanmusec/teleporter/proto"
)

func TestClassifyTargetACLRules(t *testing.T) {
	targets := []*proto.OverlayGatewayTarget{
		{Id: 1, RealAddress: "192.168.121.10", VirtualAddress: "10.241.0.10", Enabled: true},
		{Id: 2, RealAddress: "192.168.121.11", VirtualAddress: "10.241.0.11", Enabled: false},
	}
	rules := []acl.Rule{
		{Label: "acl-allow-1", Line: "real allow", Dest: netip.MustParsePrefix("192.168.121.10/32")},
		{Label: "acl-deny-2", Line: "virtual deny", Deny: true, Dest: netip.MustParsePrefix("10.241.0.10/32")},
		{Label: "acl-allow-3", Line: "not exact", Dest: netip.MustParsePrefix("192.168.121.10/31")},
		{Label: "acl-allow-4", Line: "disabled target", Dest: netip.MustParsePrefix("192.168.121.11/32")},
		{Label: "acl-allow-5", Line: "untracked prefix", Dest: netip.MustParsePrefix("10.240.0.0/24")},
		{Label: "acl-allow-6", Line: "no destination"},
	}

	got := classifyTargetACLRules(rules, targets)
	want := map[string]targetACLRule{
		"acl-allow-1": {mode: SiteModeReal, action: "allow"},
		"acl-deny-2":  {mode: SiteModeVirtual, action: "deny"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("classifyTargetACLRules = %#v, want %#v", got, want)
	}
	if empty := classifyTargetACLRules(rules, nil); len(empty) != 0 {
		t.Fatalf("classification without targets = %#v, want empty", empty)
	}
}

func TestParseTargetACLCounters(t *testing.T) {
	rules := map[string]targetACLRule{
		"acl-allow-1": {mode: SiteModeReal, action: "allow"},
		"acl-deny-2":  {mode: SiteModeVirtual, action: "deny"},
	}
	// Two rules for the same target class aggregate; unrelated and commented
	// rules are ignored; entries without a counter count as zero.
	out := []byte(`{"nftables":[
		{"metainfo":{"version":"1.0.9"}},
		{"rule":{"comment":"acl-allow-1","expr":[{"counter":{"packets":10,"bytes":800}},{"accept":null}]}},
		{"rule":{"comment":"acl-allow-1","expr":[{"counter":{"packets":5,"bytes":400}},{"accept":null}]}},
		{"rule":{"comment":"acl-deny-2","expr":[{"drop":null}]}},
		{"rule":{"comment":"acl-deny-2","expr":[{"counter":{"packets":3,"bytes":300}},{"drop":null}]}},
		{"rule":{"comment":"acl-allow-9","expr":[{"counter":{"packets":99,"bytes":9900}},{"accept":null}]}},
		{"rule":{"expr":[{"counter":{"packets":77,"bytes":7700}}]}}
	]}`)

	got, err := parseTargetACLCounters(out, rules)
	if err != nil {
		t.Fatalf("parseTargetACLCounters: %v", err)
	}
	want := []TargetACLHit{
		{Mode: SiteModeReal, Action: "allow", Packets: 15},
		{Mode: SiteModeVirtual, Action: "deny", Packets: 3},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hits = %#v, want %#v", got, want)
	}

	if _, err := parseTargetACLCounters([]byte("not json"), rules); err == nil {
		t.Fatal("malformed nft output accepted")
	}
}

func TestErrorStage(t *testing.T) {
	if got := ErrorStage(nil); got != "" {
		t.Fatalf("ErrorStage(nil) = %q", got)
	}
	if got := ErrorStage(errors.New("bad policy")); got != string(StageValidation) {
		t.Fatalf("plain error stage = %q", got)
	}
	nftErr := fmt.Errorf("apply: %w", &ApplyError{Stage: StageNft, Err: errors.New("nft failed")})
	if got := ErrorStage(nftErr); got != string(StageNft) {
		t.Fatalf("wrapped nft stage = %q", got)
	}
	if got := ErrorStage(&ApplyError{Stage: StageRoute, Err: errors.New("route failed")}); got != string(StageRoute) {
		t.Fatalf("route stage = %q", got)
	}
}
