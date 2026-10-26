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

// accessGrantACLRule is the metric classification of one compiled ACL rule.
type accessGrantACLRule struct {
	mode   string
	action string
}

// classifyAccessGrantACLRules selects ACL rules whose exact /32 destination is an
// enabled access grant address. The center emits both real and virtual access-grant /32
// rules; other ACL rules remain untracked.
func classifyAccessGrantACLRules(rules []acl.Rule, accessGrants []*proto.OverlayGatewayAccessGrant) map[string]accessGrantACLRule {
	reals := make(map[netip.Addr]struct{}, len(accessGrants))
	virtuals := make(map[netip.Addr]struct{}, len(accessGrants))
	for _, accessGrant := range accessGrants {
		if accessGrant == nil || !accessGrant.GetEnabled() {
			continue
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(accessGrant.GetRealAddress())); err == nil && addr.Is4() {
			reals[addr.Unmap()] = struct{}{}
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(accessGrant.GetVirtualAddress())); err == nil && addr.Is4() {
			virtuals[addr.Unmap()] = struct{}{}
		}
	}
	classified := make(map[string]accessGrantACLRule)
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
		classified[rule.Label] = accessGrantACLRule{mode: mode, action: action}
	}
	return classified
}

// parseAccessGrantACLCounters aggregates "nft -j list chain" counters for the
// classified access-grant ACL labels. The nft counter resets when the dynamic chain
// is rebuilt; callers handle decreases as resets.
func parseAccessGrantACLCounters(out []byte, rules map[string]accessGrantACLRule) ([]AccessGrantACLHit, error) {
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
	hits := make([]AccessGrantACLHit, 0, len(totals))
	for key, packets := range totals {
		hits = append(hits, AccessGrantACLHit{Mode: key.mode, Action: key.action, Packets: packets})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Mode != hits[j].Mode {
			return hits[i].Mode < hits[j].Mode
		}
		return hits[i].Action < hits[j].Action
	})
	return hits, nil
}
