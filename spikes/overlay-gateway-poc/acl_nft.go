package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	tpproto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayacl"
)

// gatewayACLUpdate is a fully rendered nft transaction for the dynamic ACL
// chain and the destination allowlist set.
type gatewayACLUpdate struct {
	Script     string
	Allowed    []string
	AllowRules int
	DenyRules  int
}

type aclMatch struct {
	src      netip.Prefix // invalid = any source
	dst      netip.Addr
	proto    overlayacl.Protocol
	ports    []string
	drop     bool
	priority uint32
	label    string
}

// buildGatewayACLScript compiles center ACL rules into an nft script. Only
// destinations in targets (the gateway's DNAT mappings) are enforceable; rules
// for other destinations are ignored. Admin rules for a destination replace
// the center's default any/any rule, so unmatched traffic hits the default
// drop. Device-scoped rules expand against the synced client VIP bindings.
func buildGatewayACLScript(table string, rules []*tpproto.OverlayAclRule, clients []*tpproto.OverlayClientBinding, targets []netip.Addr) (*gatewayACLUpdate, error) {
	if table == "" {
		return nil, fmt.Errorf("empty nft table")
	}
	targetSet := make(map[netip.Addr]struct{}, len(targets))
	for _, target := range targets {
		if !target.IsValid() || !target.Is4() {
			continue
		}
		targetSet[target.Unmap()] = struct{}{}
	}
	sortedTargets := make([]netip.Addr, 0, len(targetSet))
	for target := range targetSet {
		sortedTargets = append(sortedTargets, target)
	}
	sort.Slice(sortedTargets, func(i, j int) bool { return sortedTargets[i].Less(sortedTargets[j]) })

	devices := make(map[uint64]netip.Addr, len(clients))
	for _, client := range clients {
		if client == nil || len(client.GetPeerId()) == 0 {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(client.GetVirtualIp()))
		if err != nil || !addr.Is4() {
			continue
		}
		devices[client.GetDeviceId()] = addr.Unmap()
	}

	var matches []aclMatch
	allowedSet := make(map[netip.Addr]struct{})
	for i, rule := range rules {
		if rule == nil || !rule.GetEnabled() {
			continue
		}
		ruleNo := i + 1
		action, err := overlayacl.ParseAction(rule.GetAction())
		if err != nil {
			return nil, fmt.Errorf("acl rule %d: %w", ruleNo, err)
		}
		protocolName, err := overlayacl.ParseProtocol(rule.GetProtocol())
		if err != nil {
			return nil, fmt.Errorf("acl rule %d: %w", ruleNo, err)
		}
		ports, err := overlayacl.ParsePorts(protocolName, rule.GetPorts())
		if err != nil {
			return nil, fmt.Errorf("acl rule %d: %w", ruleNo, err)
		}
		dest, err := overlayacl.ParseIPv4Prefix(rule.GetDestPrefix(), "dest_prefix")
		if err != nil {
			return nil, fmt.Errorf("acl rule %d: %w", ruleNo, err)
		}
		var srcFilter netip.Prefix
		if src := strings.TrimSpace(rule.GetSrcPrefix()); src != "" {
			srcFilter, err = overlayacl.ParseIPv4Prefix(src, "src_prefix")
			if err != nil {
				return nil, fmt.Errorf("acl rule %d: %w", ruleNo, err)
			}
		}

		var sources []netip.Prefix
		if len(rule.GetDeviceIds()) > 0 {
			for _, deviceID := range rule.GetDeviceIds() {
				vip, ok := devices[deviceID]
				if !ok {
					continue
				}
				if srcFilter.IsValid() && !srcFilter.Contains(vip) {
					continue
				}
				sources = append(sources, netip.PrefixFrom(vip, 32))
			}
			if len(sources) == 0 {
				continue // device offline or outside src_prefix; refresh on next sync
			}
		} else if srcFilter.IsValid() {
			sources = append(sources, srcFilter)
		} else {
			sources = append(sources, netip.Prefix{}) // any source
		}
		sort.SliceStable(sources, func(i, j int) bool {
			if sources[i].IsValid() != sources[j].IsValid() {
				return sources[i].IsValid()
			}
			return sources[i].String() < sources[j].String()
		})

		for _, target := range sortedTargets {
			if !dest.Contains(target) {
				continue
			}
			if action == overlayacl.ActionAllow {
				allowedSet[target] = struct{}{}
			}
			for _, src := range sources {
				matches = append(matches, aclMatch{
					src:      src,
					dst:      target,
					proto:    protocolName,
					ports:    ports,
					drop:     action == overlayacl.ActionDeny,
					priority: rule.GetPriority(),
					label:    fmt.Sprintf("acl-%s-%d", action, ruleNo),
				})
			}
		}
	}

	allowed := make([]string, 0, len(allowedSet))
	for target := range allowedSet {
		allowed = append(allowed, target.String())
	}
	sort.Strings(allowed)

	// Higher priority first; at equal priority deny precedes allow (the
	// pre-priority behavior) while preserving rule order inside each group.
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].priority != matches[j].priority {
			return matches[i].priority > matches[j].priority
		}
		if matches[i].drop != matches[j].drop {
			return matches[i].drop
		}
		return false
	})

	var b strings.Builder
	fmt.Fprintf(&b, "flush chain ip %s acl_dynamic\n", table)
	allowRules, denyRules := 0, 0
	for _, match := range matches {
		writeACLMatch(&b, table, match)
		if match.drop {
			denyRules++
		} else {
			allowRules++
		}
	}
	fmt.Fprintf(&b, "add rule ip %s acl_dynamic ip daddr @allowed_dst counter drop comment \"acl-default\"\n", table)
	fmt.Fprintf(&b, "flush set ip %s allowed_dst\n", table)
	if len(allowed) > 0 {
		fmt.Fprintf(&b, "add element ip %s allowed_dst { %s }\n", table, strings.Join(allowed, ", "))
	}
	return &gatewayACLUpdate{
		Script:     b.String(),
		Allowed:    allowed,
		AllowRules: allowRules,
		DenyRules:  denyRules,
	}, nil
}

func writeACLMatch(b *strings.Builder, table string, match aclMatch) {
	fmt.Fprintf(b, "add rule ip %s acl_dynamic ", table)
	if match.src.IsValid() {
		fmt.Fprintf(b, "ip saddr %s ", match.src)
	}
	fmt.Fprintf(b, "ip daddr %s ", match.dst)
	switch match.proto {
	case overlayacl.ProtocolTCP:
		b.WriteString("ip protocol tcp ")
		if len(match.ports) > 0 {
			fmt.Fprintf(b, "tcp dport { %s } ", strings.Join(match.ports, ", "))
		}
	case overlayacl.ProtocolUDP:
		b.WriteString("ip protocol udp ")
		if len(match.ports) > 0 {
			fmt.Fprintf(b, "udp dport { %s } ", strings.Join(match.ports, ", "))
		}
	case overlayacl.ProtocolICMP:
		b.WriteString("ip protocol icmp ")
	}
	b.WriteString("counter ")
	if match.drop {
		b.WriteString("drop")
	} else {
		b.WriteString("accept")
	}
	fmt.Fprintf(b, " comment \"%s\"\n", match.label)
}
