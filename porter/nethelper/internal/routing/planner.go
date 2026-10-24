// Package routing owns split-route planning and platform route installation.
// The planner is pure: callers provide current interface prefixes and route
// entries, and receive an add/remove plan without touching the host.
package routing

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

// ExistingRoute is an exact-prefix route already installed on the host.
type ExistingRoute struct {
	Prefix netip.Prefix
	Iface  string
}

type Warning struct {
	Code   string
	Detail string
}

type Conflict struct {
	Prefix netip.Prefix
	Detail string
}

type Input struct {
	Egress   []netip.Prefix
	Local    []netip.Prefix
	Existing []ExistingRoute
	TunName  string
}

type Plan struct {
	Add       []netip.Prefix
	Present   []netip.Prefix
	Skip      []Conflict
	Conflicts []Conflict
	Warnings  []Warning
}

// Build computes the minimal set of egress routes that can be added safely.
// Local prefixes include every connected IPv4 subnet except the TUN itself.
func Build(in Input) (*Plan, error) {
	egress, err := Normalize(in.Egress)
	if err != nil {
		return nil, err
	}
	plan := &Plan{}
	for _, p := range egress {
		if reason, skip := localOverlap(p, in.Local); skip {
			plan.Skip = append(plan.Skip, Conflict{Prefix: p, Detail: reason})
			plan.Warnings = append(plan.Warnings, Warning{Code: "local_subnet_overlap", Detail: fmt.Sprintf("%s: %s", p, reason)})
			continue
		}
		if conflict, found := routeConflict(p, in.Existing, in.TunName); found {
			if conflict.Detail == "" {
				plan.Present = append(plan.Present, p)
				continue
			}
			plan.Conflicts = append(plan.Conflicts, conflict)
			plan.Warnings = append(plan.Warnings, Warning{Code: "route_conflict", Detail: fmt.Sprintf("%s: %s", p, conflict.Detail)})
			continue
		}
		plan.Add = append(plan.Add, p)
	}
	if len(plan.Add) == 0 && len(plan.Present) == 0 {
		code := "route_conflict"
		if len(plan.Skip) > 0 {
			code = "local_subnet_overlap"
		}
		return plan, &model.Error{Code: code, Message: "没有可安全接管的网关出口网段"}
	}
	return plan, nil
}

func localOverlap(egress netip.Prefix, local []netip.Prefix) (string, bool) {
	for _, l := range local {
		if !l.IsValid() || !l.Addr().Is4() {
			continue
		}
		l = l.Masked()
		if !l.Overlaps(egress) {
			continue
		}
		switch {
		case l == egress:
			return fmt.Sprintf("与本机直连网段 %s 完全相同", l), true
		case l.Bits() < egress.Bits():
			return fmt.Sprintf("本机直连网段 %s 已包含该出口", l), true
		default:
			return fmt.Sprintf("该出口包含本机直连网段 %s", l), true
		}
	}
	return "", false
}

func routeConflict(egress netip.Prefix, existing []ExistingRoute, tunName string) (Conflict, bool) {
	for _, r := range existing {
		if !r.Prefix.IsValid() || !r.Prefix.Addr().Is4() {
			continue
		}
		if r.Prefix.Masked() != egress {
			continue
		}
		if tunName != "" && r.Iface == tunName {
			return Conflict{Prefix: egress}, true
		}
		return Conflict{Prefix: egress, Detail: fmt.Sprintf("已存在指向 %s 的同前缀路由", r.Iface)}, true
	}
	return Conflict{}, false
}

// Normalize drops covered prefixes and merges adjacent siblings. The result is
// sorted by network address.
func Normalize(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	if len(prefixes) == 0 {
		return nil, &model.Error{Code: "invalid_config", Message: "出口网段为空"}
	}
	ps := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, &model.Error{Code: "invalid_config", Message: "仅支持 IPv4 出口网段"}
		}
		if p.Bits() == 0 {
			return nil, &model.Error{Code: "invalid_config", Message: "不允许接管默认路由"}
		}
		if p.Bits() < 8 {
			return nil, &model.Error{Code: "invalid_config", Message: "出口网段过宽"}
		}
		if p.Overlaps(model.FakePool) {
			return nil, &model.Error{Code: "pool_conflict", Message: "出口网段与 fake-IP 地址池冲突"}
		}
		if p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() || p.Addr().IsUnspecified() {
			return nil, &model.Error{Code: "invalid_config", Message: "不允许的出口网段"}
		}
		ps = append(ps, p.Masked())
	}
	sort.Slice(ps, func(i, j int) bool {
		if c := ps[i].Addr().Compare(ps[j].Addr()); c != 0 {
			return c < 0
		}
		return ps[i].Bits() < ps[j].Bits()
	})
	unique := ps[:0]
	for _, p := range ps {
		if len(unique) > 0 && unique[len(unique)-1] == p {
			continue
		}
		covered := false
		for _, kept := range unique {
			if kept.Bits() <= p.Bits() && kept.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			unique = append(unique, p)
		}
	}
	return mergeSiblings(unique), nil
}

func mergeSiblings(ps []netip.Prefix) []netip.Prefix {
	for {
		merged := false
		out := make([]netip.Prefix, 0, len(ps))
		for i := 0; i < len(ps); i++ {
			p := ps[i]
			if i+1 < len(ps) && canMerge(p, ps[i+1]) {
				out = append(out, netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked())
				i++
				merged = true
				continue
			}
			out = append(out, p)
		}
		sort.Slice(out, func(i, j int) bool {
			if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
				return c < 0
			}
			return out[i].Bits() < out[j].Bits()
		})
		ps = out
		if !merged {
			return ps
		}
	}
}

func canMerge(a, b netip.Prefix) bool {
	if a.Bits() != b.Bits() || a.Bits() == 0 {
		return false
	}
	bits := a.Bits() - 1
	parent := netip.PrefixFrom(a.Addr(), bits).Masked()
	return parent == netip.PrefixFrom(b.Addr(), bits).Masked()
}

// Difference returns prefixes present in prev but absent from next. It is used
// to keep old routes during an update until the new routes are installed.
func Difference(prev, next []netip.Prefix) []netip.Prefix {
	set := make(map[netip.Prefix]struct{}, len(next))
	for _, p := range next {
		set[p] = struct{}{}
	}
	out := make([]netip.Prefix, 0, len(prev))
	for _, p := range prev {
		if _, ok := set[p]; !ok {
			out = append(out, p)
		}
	}
	return out
}
