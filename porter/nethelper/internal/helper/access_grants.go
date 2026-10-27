package helper

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

// accessGrantPlan is one validated access-grant route request. The real address is
// optional; virtual access is always available through the base prefixes.
type accessGrantPlan struct {
	id            uint64
	networkUID    uint64
	virtual       netip.Addr
	real          netip.Addr
	hasReal       bool
	preferVirtual bool
}

type accessGrantRouteChoice struct {
	result     helperapi.AccessGrantRouteResult
	install    netip.Addr
	hasInstall bool
}

func parseAccessGrantPlans(routes []netip.Prefix, vip netip.Addr, raw []helperapi.AccessGrantRoutePlan) ([]accessGrantPlan, error) {
	if len(raw) > maxAccessGrantRoutes {
		return nil, fmt.Errorf("access_grants: at most %d access grants are allowed", maxAccessGrantRoutes)
	}
	out := make([]accessGrantPlan, 0, len(raw))
	seenKey := make(map[accessGrantKey]struct{}, len(raw))
	seenVirtual := make(map[netip.Addr]struct{}, len(raw))
	for i, item := range raw {
		if item.AccessGrantID == 0 {
			return nil, fmt.Errorf("access grant %d: access_grant_id is required", i+1)
		}
		key := accessGrantKey{network: item.NetworkUID, id: item.AccessGrantID}
		if _, exists := seenKey[key]; exists {
			return nil, fmt.Errorf("access grant %d: duplicate access grant %d in network %d", i+1, item.AccessGrantID, item.NetworkUID)
		}
		seenKey[key] = struct{}{}
		virtual, err := netip.ParseAddr(strings.TrimSpace(item.VirtualAddress))
		if err != nil || !virtual.Is4() {
			return nil, fmt.Errorf("access grant %d: virtual_address %q is not IPv4", i+1, item.VirtualAddress)
		}
		virtual = virtual.Unmap()
		if virtual == vip {
			return nil, fmt.Errorf("access grant %d: virtual_address %s is the client virtual IP", i+1, virtual)
		}
		if !routableVirtual(routes, virtual) {
			return nil, fmt.Errorf("access grant %d: virtual_address %s is outside the authorized prefixes", i+1, virtual)
		}
		if _, exists := seenVirtual[virtual]; exists {
			return nil, fmt.Errorf("access grant %d: duplicate virtual_address %s", i+1, virtual)
		}
		seenVirtual[virtual] = struct{}{}
		plan := accessGrantPlan{
			id: item.AccessGrantID, networkUID: item.NetworkUID,
			virtual: virtual, preferVirtual: item.PreferVirtual,
		}
		if rawReal := strings.TrimSpace(item.RealAddress); rawReal != "" {
			real, err := netip.ParseAddr(rawReal)
			if err != nil || !validAccessGrantReal(real.Unmap()) {
				return nil, fmt.Errorf("access grant %d: real_address %q is not a usable unicast IPv4 address", i+1, item.RealAddress)
			}
			real = real.Unmap()
			for _, prefix := range routes {
				if prefix.Contains(real) {
					return nil, fmt.Errorf("access grant %d: real_address %s overlaps an overlay prefix %s", i+1, real, prefix)
				}
			}
			if real == vip {
				return nil, fmt.Errorf("access grant %d: real_address is the client virtual IP", i+1)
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

func validAccessGrantReal(addr netip.Addr) bool {
	return addr.Is4() && addr.IsGlobalUnicast() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast()
}

// conflictChecker reports whether an address is already owned by a local
// address or a non-default route. Implementations may snapshot the local tables
// once and reuse them for every access grant in a plan.
type conflictChecker func(netip.Addr) (bool, error)

// chooseAccessGrantRoutes applies the helper-local route policy. Virtual access is
// the safe default; real access is used only when the center prefers it and no
// local route or local address already owns that /32. Duplicate real addresses
// in one plan are always downgraded to virtual.
func chooseAccessGrantRoutes(plans []accessGrantPlan, conflict conflictChecker) ([]accessGrantRouteChoice, error) {
	realCounts := make(map[netip.Addr]int, len(plans))
	for _, plan := range plans {
		if plan.hasReal {
			realCounts[plan.real]++
		}
	}
	out := make([]accessGrantRouteChoice, 0, len(plans))
	for _, plan := range plans {
		result := helperapi.AccessGrantRouteResult{
			AccessGrantID: plan.id, NetworkUID: plan.networkUID,
			AccessAddress: plan.virtual.String(),
			AccessMode:    helperapi.AccessModeVirtual,
			RouteState:    helperapi.RouteStateActive,
		}
		choice := accessGrantRouteChoice{result: result}
		useVirtual := func(fallbackReason string) error {
			if fallbackReason != "" {
				choice.result.RouteState = helperapi.RouteStateFallback
				choice.result.Reason = fallbackReason
			}
			conflicts, err := conflict(plan.virtual)
			if err != nil {
				return fmt.Errorf("access grant %d: inspect virtual route: %w", plan.id, err)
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
				return nil, fmt.Errorf("access grant %d: inspect local route: %w", plan.id, err)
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

type accessGrantKey struct {
	network uint64
	id      uint64
}

func chooseResults(choices []accessGrantRouteChoice) []helperapi.AccessGrantRouteResult {
	out := make([]helperapi.AccessGrantRouteResult, 0, len(choices))
	for _, choice := range choices {
		out = append(out, choice.result)
	}
	return out
}

func installAddrs(choices []accessGrantRouteChoice) []netip.Addr {
	out := make([]netip.Addr, 0, len(choices))
	for _, choice := range choices {
		if choice.hasInstall {
			out = append(out, choice.install)
		}
	}
	return out
}

// applyAccessGrantPlans replaces the capture's access-grant /32 routes and returns the
// helper-selected access address for every planned access grant. Old access-grant routes
// are removed before conflict probes so stale routes cannot force a fallback.
func applyAccessGrantPlans(c *capture, plans []accessGrantPlan) ([]helperapi.AccessGrantRouteResult, error) {
	c.ClearAccessGrantRoutes()
	checker, err := newLocalConflictChecker(c.Name())
	if err != nil {
		return nil, err
	}
	choices, err := chooseAccessGrantRoutes(plans, checker)
	if err != nil {
		return nil, err
	}
	for _, addr := range installAddrs(choices) {
		if err := c.AddAccessGrantRoute(addr); err != nil {
			c.ClearAccessGrantRoutes()
			return nil, err
		}
	}
	return chooseResults(choices), nil
}
