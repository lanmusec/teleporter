package datapath

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/lanmusec/teleporter/gateway/internal/acl"
	proto "github.com/lanmusec/teleporter/proto"
)

// targetACLRule is the metric classification of one compiled ACL rule.
type targetACLRule struct {
	mode   string
	action string
}

// classifyTargetACLRules selects ACL rules whose exact /32 destination is an
// enabled target address. The center emits both real and virtual target /32
// rules; other ACL rules remain untracked.
func classifyTargetACLRules(rules []acl.Rule, targets []*proto.OverlayGatewayTarget) map[string]targetACLRule {
	reals := make(map[netip.Addr]struct{}, len(targets))
	virtuals := make(map[netip.Addr]struct{}, len(targets))
	for _, target := range targets {
		if target == nil || !target.GetEnabled() {
			continue
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(target.GetRealAddress())); err == nil && addr.Is4() {
			reals[addr.Unmap()] = struct{}{}
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(target.GetVirtualAddress())); err == nil && addr.Is4() {
			virtuals[addr.Unmap()] = struct{}{}
		}
	}
	classified := make(map[string]targetACLRule)
	for _, rule := range rules {
		if !rule.Dest.IsValid() || rule.Dest.Bits() != 32 {
			continue
		}
		addr := rule.Dest.Addr()
		mode := ""
		if _, ok := reals[addr]; ok {
			mode = SiteModeReal
		} else if _, ok := virtuals[addr]; ok {
			mode = SiteModeVirtual
		}
		if mode == "" {
			continue
		}
		action := "allow"
		if rule.Deny {
			action = "deny"
		}
		classified[rule.Label] = targetACLRule{mode: mode, action: action}
	}
	return classified
}

// parseTargetACLCounters aggregates "nft -j list chain" counters for the
// classified target ACL labels. The nft counter resets when the dynamic chain
// is rebuilt; callers handle decreases as resets.
func parseTargetACLCounters(out []byte, rules map[string]targetACLRule) ([]TargetACLHit, error) {
	var doc struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("parse nft acl counters: %w", err)
	}
	type hitKey struct {
		mode   string
		action string
	}
	totals := make(map[hitKey]uint64)
	for _, raw := range doc.Nftables {
		var entry struct {
			Rule *struct {
				Comment string                       `json:"comment"`
				Expr    []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil || entry.Rule == nil {
			continue
		}
		class, ok := rules[entry.Rule.Comment]
		if !ok {
			continue
		}
		var packets uint64
		for _, expr := range entry.Rule.Expr {
			rawCounter, ok := expr["counter"]
			if !ok {
				continue
			}
			var counter struct {
				Packets uint64 `json:"packets"`
			}
			if err := json.Unmarshal(rawCounter, &counter); err != nil {
				continue
			}
			packets += counter.Packets
		}
		totals[hitKey{mode: class.mode, action: class.action}] += packets
	}
	hits := make([]TargetACLHit, 0, len(totals))
	for key, packets := range totals {
		hits = append(hits, TargetACLHit{Mode: key.mode, Action: key.action, Packets: packets})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Mode != hits[j].Mode {
			return hits[i].Mode < hits[j].Mode
		}
		return hits[i].Action < hits[j].Action
	})
	return hits, nil
}
