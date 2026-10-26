package helper

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

// targetPlan is one validated target route request. The real address is
// optional; virtual access is always available through the base prefixes.
type targetPlan struct {
	id            uint64
	networkUID    uint64
	virtual       netip.Addr
	real          netip.Addr
	hasReal       bool
	preferVirtual bool
}

type targetRouteChoice struct {
	result     helperapi.TargetRouteResult
	install    netip.Addr
	hasInstall bool
}

func parseTargetPlans(routes []netip.Prefix, vip netip.Addr, raw []helperapi.TargetRoutePlan) ([]targetPlan, error) {
	if len(raw) > maxTargetRoutes {
		return nil, fmt.Errorf("targets: at most %d targets are allowed", maxTargetRoutes)
	}
	out := make([]targetPlan, 0, len(raw))
	seenKey := make(map[targetKey]struct{}, len(raw))
	seenVirtual := make(map[netip.Addr]struct{}, len(raw))
	for i, item := range raw {
		if item.TargetID == 0 {
			return nil, fmt.Errorf("target %d: target_id is required", i+1)
		}
		key := targetKey{network: item.NetworkUID, id: item.TargetID}
		if _, exists := seenKey[key]; exists {
			return nil, fmt.Errorf("target %d: duplicate target %d in network %d", i+1, item.TargetID, item.NetworkUID)
		}
		seenKey[key] = struct{}{}
		virtual, err := netip.ParseAddr(strings.TrimSpace(item.VirtualAddress))
		if err != nil || !virtual.Is4() {
			return nil, fmt.Errorf("target %d: virtual_address %q is not IPv4", i+1, item.VirtualAddress)
		}
		virtual = virtual.Unmap()
		if virtual == vip {
			return nil, fmt.Errorf("target %d: virtual_address %s is the client virtual IP", i+1, virtual)
		}
		if !routableVirtual(routes, virtual) {
			return nil, fmt.Errorf("target %d: virtual_address %s is outside the authorized prefixes", i+1, virtual)
		}
		if _, exists := seenVirtual[virtual]; exists {
			return nil, fmt.Errorf("target %d: duplicate virtual_address %s", i+1, virtual)
		}
		seenVirtual[virtual] = struct{}{}
		plan := targetPlan{
			id: item.TargetID, networkUID: item.NetworkUID,
			virtual: virtual, preferVirtual: item.PreferVirtual,
		}
		if rawReal := strings.TrimSpace(item.RealAddress); rawReal != "" {
			real, err := netip.ParseAddr(rawReal)
			if err != nil || !validTargetReal(real.Unmap()) {
				return nil, fmt.Errorf("target %d: real_address %q is not a usable unicast IPv4 address", i+1, item.RealAddress)
			}
			real = real.Unmap()
			for _, prefix := range routes {
				if prefix.Contains(real) {
					return nil, fmt.Errorf("target %d: real_address %s overlaps an overlay prefix %s", i+1, real, prefix)
				}
			}
			if real == vip {
				return nil, fmt.Errorf("target %d: real_address is the client virtual IP", i+1)
			}
			plan.real, plan.hasReal = real, true
		}
		out = append(out, plan)
	}
	return out, nil
}

func routableVirtual(routes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range routes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func validTargetReal(addr netip.Addr) bool {
	return addr.Is4() && addr.IsGlobalUnicast() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast()
}

// chooseTargetRoutes applies the helper-local route policy. Virtual access is
// the safe default; real access is used only when the center prefers it and no
// local route or local address already owns that /32. Duplicate real addresses
// in one plan are always downgraded to virtual.
func chooseTargetRoutes(plans []targetPlan, conflict func(netip.Addr) (bool, error)) ([]targetRouteChoice, error) {
	realCounts := make(map[netip.Addr]int, len(plans))
	for _, plan := range plans {
		if plan.hasReal {
			realCounts[plan.real]++
		}
	}
	out := make([]targetRouteChoice, 0, len(plans))
	for _, plan := range plans {
		result := helperapi.TargetRouteResult{
			TargetID: plan.id, NetworkUID: plan.networkUID,
			AccessAddress: plan.virtual.String(),
			AccessMode:    helperapi.AccessModeVirtual,
			RouteState:    helperapi.RouteStateActive,
		}
		choice := targetRouteChoice{result: result}
		useVirtual := func(fallbackReason string) error {
			if fallbackReason != "" {
				choice.result.RouteState = helperapi.RouteStateFallback
				choice.result.Reason = fallbackReason
			}
			conflicts, err := conflict(plan.virtual)
			if err != nil {
				return fmt.Errorf("target %d: inspect virtual route: %w", plan.id, err)
			}
			if conflicts {
				choice.result.RouteState = helperapi.RouteStateUnavailable
				choice.result.Reason = "virtual_route_conflict"
			}
			return nil
		}
		switch {
		case plan.preferVirtual:
			if err := useVirtual(""); err != nil {
				return nil, err
			}
		case !plan.hasReal:
			if err := useVirtual("real_address_unavailable"); err != nil {
				return nil, err
			}
		case realCounts[plan.real] > 1:
			if err := useVirtual("duplicate_real"); err != nil {
				return nil, err
			}
		default:
			conflicts, err := conflict(plan.real)
			if err != nil {
				return nil, fmt.Errorf("target %d: inspect local route: %w", plan.id, err)
			}
			if conflicts {
				if err := useVirtual("local_route_conflict"); err != nil {
					return nil, err
				}
				break
			}
			choice.result.AccessAddress = plan.real.String()
			choice.result.AccessMode = helperapi.AccessModeReal
			choice.install, choice.hasInstall = plan.real, true
		}
		out = append(out, choice)
	}
	return out, nil
}

type targetKey struct {
	network uint64
	id      uint64
}

func chooseResults(choices []targetRouteChoice) []helperapi.TargetRouteResult {
	out := make([]helperapi.TargetRouteResult, 0, len(choices))
	for _, choice := range choices {
		out = append(out, choice.result)
	}
	return out
}

func installAddrs(choices []targetRouteChoice) []netip.Addr {
	out := make([]netip.Addr, 0, len(choices))
	for _, choice := range choices {
		if choice.hasInstall {
			out = append(out, choice.install)
		}
	}
	return out
}

// applyTargetPlans replaces the capture's target /32 routes and returns the
// helper-selected access address for every planned target. Old target routes
// are removed before conflict probes so stale routes cannot force a fallback.
func applyTargetPlans(c *capture, plans []targetPlan) ([]helperapi.TargetRouteResult, error) {
	c.ClearTargetRoutes()
	choices, err := chooseTargetRoutes(plans, func(addr netip.Addr) (bool, error) {
		return localRouteConflict(addr, c.Name())
	})
	if err != nil {
		return nil, err
	}
	for _, addr := range installAddrs(choices) {
		if err := c.AddTargetRoute(addr); err != nil {
			c.ClearTargetRoutes()
			return nil, err
		}
	}
	return chooseResults(choices), nil
}
