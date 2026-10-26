// Package acl compiles center overlay ACL rules into nftables rules for the
// gateway's virtual-destination raw prerouting chain.
package acl

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayacl"
)

// Rule is one rendered nft rule.
type Rule struct {
	Line  string
	Deny  bool
	Label string
	// Dest is the rule's destination prefix. It lets the datapath classify
	// access-grant /32 rules for hit counters without parsing nft output text.
	Dest netip.Prefix
}

// Result is the compiled dynamic ACL chain content.
type Result struct {
	Rules      []Rule
	AllowRules int
	DenyRules  int
}

type match struct {
	src      netip.Prefix
	dst      netip.Prefix
	proto    overlayacl.Protocol
	ports    []string
	drop     bool
	priority uint32
	label    string
}

// Compile expands rule principals against the current VIP bindings and skips
// rules that cannot match an allowed destination. allowedDestinations contains
// the mapped virtual prefixes plus enabled real access grant /32s owned by this
// gateway. The base nft chain owns the final default drop; this package only
// emits ordered rules.
func Compile(table string, rules []*proto.OverlayAclRule, clients []*proto.OverlayClientBinding, allowedDestinations []netip.Prefix, now time.Time) (*Result, error) {
	if table == "" {
		return nil, fmt.Errorf("empty nft table")
	}
	if len(allowedDestinations) == 0 {
		return &Result{}, nil
	}
	devices := make(map[uint64]netip.Addr, len(clients))
	for _, c := range clients {
		if c == nil || len(c.GetPeerId()) == 0 {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(c.GetVirtualIp()))
		if err != nil || !addr.Is4() {
			continue
		}
		devices[c.GetDeviceId()] = addr.Unmap()
	}

	var matches []match
	for i, rule := range rules {
		if rule == nil || !rule.GetEnabled() || !active(rule, now) {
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
		if !overlapsAny(dest, allowedDestinations) {
			continue
		}
		var srcFilter netip.Prefix
		if raw := strings.TrimSpace(rule.GetSrcPrefix()); raw != "" {
			srcFilter, err = overlayacl.ParseIPv4Prefix(raw, "src_prefix")
			if err != nil {
				return nil, fmt.Errorf("acl rule %d: %w", ruleNo, err)
			}
		}

		var sources []netip.Prefix
		switch {
		case len(rule.GetDeviceIds()) > 0:
			for _, id := range rule.GetDeviceIds() {
				vip, ok := devices[id]
				if !ok {
					continue
				}
				if srcFilter.IsValid() && !srcFilter.Contains(vip) {
					continue
				}
				sources = append(sources, netip.PrefixFrom(vip, 32))
			}
		case srcFilter.IsValid():
			sources = []netip.Prefix{srcFilter}
		default:
			sources = []netip.Prefix{{}} // any source
		}
		sort.SliceStable(sources, func(i, j int) bool {
			if sources[i].IsValid() != sources[j].IsValid() {
				return sources[i].IsValid()
			}
			return false
		})
		for _, src := range sources {
			matches = append(matches, match{
				src:      src,
				dst:      dest,
				proto:    protocolName,
				ports:    ports,
				drop:     action == overlayacl.ActionDeny,
				priority: rule.GetPriority(),
				label:    fmt.Sprintf("acl-%s-%d", action, ruleNo),
			})
		}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].priority != matches[j].priority {
			return matches[i].priority > matches[j].priority
		}
		if matches[i].drop != matches[j].drop {
			return matches[i].drop
		}
		return false
	})

	out := &Result{Rules: make([]Rule, 0, len(matches))}
	for _, m := range matches {
		line := render(table, m)
		out.Rules = append(out.Rules, Rule{Line: line, Deny: m.drop, Label: m.label, Dest: m.dst})
		if m.drop {
			out.DenyRules++
		} else {
			out.AllowRules++
		}
	}
	return out, nil
}

func active(rule *proto.OverlayAclRule, now time.Time) bool {
	unix := now.Unix()
	if rule.GetNotBefore() != 0 && unix < rule.GetNotBefore() {
		return false
	}
	if rule.GetNotAfter() != 0 && unix >= rule.GetNotAfter() {
		return false
	}
	return true
}

func overlapsAny(dst netip.Prefix, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if dst.Overlaps(p) {
			return true
		}
	}
	return false
}

func render(table string, m match) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add rule ip %s acl_dynamic ", table)
	if m.src.IsValid() {
		fmt.Fprintf(&b, "ip saddr %s ", m.src)
	}
	fmt.Fprintf(&b, "ip daddr %s ", m.dst)
	switch m.proto {
	case overlayacl.ProtocolTCP:
		b.WriteString("ip protocol tcp ")
		if len(m.ports) > 0 {
			fmt.Fprintf(&b, "tcp dport { %s } ", strings.Join(m.ports, ", "))
		}
	case overlayacl.ProtocolUDP:
		b.WriteString("ip protocol udp ")
		if len(m.ports) > 0 {
			fmt.Fprintf(&b, "udp dport { %s } ", strings.Join(m.ports, ", "))
		}
	case overlayacl.ProtocolICMP:
		b.WriteString("ip protocol icmp ")
	}
	b.WriteString("counter ")
	if m.drop {
		b.WriteString("drop")
	} else {
		b.WriteString("accept")
	}
	fmt.Fprintf(&b, " comment %q", m.label)
	return b.String()
}
