package engine

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

type accessGrantAccessKey struct {
	networkUID uint64
	id         uint64
}

func accessGrantKeyForView(view AccessGrantView) accessGrantAccessKey {
	return accessGrantAccessKey{networkUID: view.NetworkUID, id: view.ID}
}

// accessGrantRouteCounts summarizes the effective access-grant state exposed in
// engine status. Pending routes are counted nowhere; they only exist while the
// helper decision is outstanding.
func accessGrantRouteCounts(accessGrants []AccessGrantView) (realRoutes, virtualRoutes, fallbacks, failures, conflicts int) {
	for _, grant := range accessGrants {
		if grant.Conflict {
			conflicts++
		}
		switch grant.RouteState {
		case helperapi.RouteStateActive:
			switch grant.AccessMode {
			case helperapi.AccessModeReal:
				realRoutes++
			case helperapi.AccessModeVirtual:
				virtualRoutes++
			}
		case helperapi.RouteStateFallback:
			fallbacks++
		case helperapi.RouteStateUnavailable:
			failures++
		}
	}
	return realRoutes, virtualRoutes, fallbacks, failures, conflicts
}

func accessGrantKeyForPlan(plan helperapi.AccessGrantRoutePlan) accessGrantAccessKey {
	return accessGrantAccessKey{networkUID: plan.NetworkUID, id: plan.AccessGrantID}
}

func accessGrantRoutePlans(views []AccessGrantView) []helperapi.AccessGrantRoutePlan {
	out := make([]helperapi.AccessGrantRoutePlan, 0, len(views))
	for _, view := range views {
		plan := helperapi.AccessGrantRoutePlan{
			AccessGrantID: view.ID, NetworkUID: view.NetworkUID,
			VirtualAddress: view.VirtualAddress,
			PreferVirtual:  view.AccessMode != helperapi.AccessModeReal,
		}
		if !plan.PreferVirtual && view.RealAddress != "" {
			plan.RealAddress = view.RealAddress
		}
		out = append(out, plan)
	}
	return out
}

// validateAccessGrantResults checks helper output against the plans it was given.
// Every returned result must describe a planned access grant and use exactly the
// planned virtual or real address. If strict is true, every plan must have a
// result so a partial helper reply cannot silently expose stale access state.
func validateAccessGrantResults(plans []helperapi.AccessGrantRoutePlan, results []helperapi.AccessGrantRouteResult, strict bool) error {
	byKey := make(map[accessGrantAccessKey]helperapi.AccessGrantRoutePlan, len(plans))
	for _, plan := range plans {
		key := accessGrantKeyForPlan(plan)
		if _, exists := byKey[key]; exists {
			return fmt.Errorf("engine: duplicate access-grant plan %d in network %d", plan.AccessGrantID, plan.NetworkUID)
		}
		byKey[key] = plan
	}
	seen := make(map[accessGrantAccessKey]struct{}, len(results))
	for _, result := range results {
		key := accessGrantAccessKey{networkUID: result.NetworkUID, id: result.AccessGrantID}
		plan, ok := byKey[key]
		if !ok {
			return fmt.Errorf("engine: net-helper returned unknown access grant %d in network %d", result.AccessGrantID, result.NetworkUID)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("engine: net-helper returned duplicate access grant %d in network %d", result.AccessGrantID, result.NetworkUID)
		}
		seen[key] = struct{}{}
		if result.RouteState == helperapi.RouteStateUnavailable {
			continue
		}
		if result.RouteState != helperapi.RouteStateActive && result.RouteState != helperapi.RouteStateFallback {
			return fmt.Errorf("engine: access grant %d has invalid route state %q", result.AccessGrantID, result.RouteState)
		}
		access, err := netip.ParseAddr(strings.TrimSpace(result.AccessAddress))
		if err != nil || !access.Is4() {
			return fmt.Errorf("engine: access grant %d access address %q is not IPv4", result.AccessGrantID, result.AccessAddress)
		}
		access = access.Unmap()
		virtual, _ := netip.ParseAddr(plan.VirtualAddress)
		switch result.AccessMode {
		case helperapi.AccessModeVirtual:
			if access != virtual.Unmap() {
				return fmt.Errorf("engine: access grant %d virtual access address %s does not match plan %s", result.AccessGrantID, access, virtual)
			}
			if !plan.PreferVirtual && result.RouteState != helperapi.RouteStateFallback {
				return fmt.Errorf("engine: access grant %d fell back to virtual without fallback state", result.AccessGrantID)
			}
		case helperapi.AccessModeReal:
			real, err := netip.ParseAddr(plan.RealAddress)
			if plan.PreferVirtual || err != nil || !real.Is4() || access != real.Unmap() {
				return fmt.Errorf("engine: access grant %d returned an unplanned real access address %s", result.AccessGrantID, access)
			}
			if result.RouteState != helperapi.RouteStateActive {
				return fmt.Errorf("engine: access grant %d real access is not active", result.AccessGrantID)
			}
		default:
			return fmt.Errorf("engine: access grant %d has invalid access mode %q", result.AccessGrantID, result.AccessMode)
		}
	}
	if strict {
		for key := range byKey {
			if _, ok := seen[key]; !ok {
				return fmt.Errorf("engine: net-helper omitted access grant %d in network %d", key.id, key.networkUID)
			}
		}
	}
	return nil
}

// synthesizeVirtualResults is used when the local capture cannot install real
// access-grant routes (headless capture or capture disabled). The virtual
// address remains reachable through the base overlay route.
func synthesizeVirtualResults(views []AccessGrantView, fallbackReason string) []helperapi.AccessGrantRouteResult {
	out := make([]helperapi.AccessGrantRouteResult, 0, len(views))
	for _, view := range views {
		result := helperapi.AccessGrantRouteResult{
			AccessGrantID: view.ID, NetworkUID: view.NetworkUID,
			AccessAddress: view.VirtualAddress,
			AccessMode:    helperapi.AccessModeVirtual,
			RouteState:    helperapi.RouteStateActive,
		}
		if fallbackReason != "" && view.AccessMode == helperapi.AccessModeReal {
			result.RouteState = helperapi.RouteStateFallback
			result.Reason = fallbackReason
		}
		out = append(out, result)
	}
	return out
}

// overlayAccessGrantViews overlays helper-selected access state onto the center
// recommendation for display and the engine status contract.
func overlayAccessGrantViews(views []AccessGrantView, results []helperapi.AccessGrantRouteResult) []AccessGrantView {
	byKey := make(map[accessGrantAccessKey]helperapi.AccessGrantRouteResult, len(results))
	for _, result := range results {
		byKey[accessGrantAccessKey{networkUID: result.NetworkUID, id: result.AccessGrantID}] = result
	}
	out := append([]AccessGrantView(nil), views...)
	for i := range out {
		result, ok := byKey[accessGrantKeyForView(out[i])]
		if !ok {
			continue
		}
		out[i].RouteState = result.RouteState
		out[i].Reason = result.Reason
		if result.AccessAddress != "" {
			out[i].AccessAddress = result.AccessAddress
		}
		if result.AccessMode != "" {
			out[i].AccessMode = result.AccessMode
		}
	}
	return out
}

// activeAccessGrantRoutes maps helper-approved real /32s to their owner gateway.
// Virtual access grants already route through the base overlay prefixes.
func activeAccessGrantRoutes(views []AccessGrantView, results []helperapi.AccessGrantRouteResult) []accessGrantRoute {
	byKey := make(map[accessGrantAccessKey]AccessGrantView, len(views))
	for _, view := range views {
		byKey[accessGrantKeyForView(view)] = view
	}
	out := make([]accessGrantRoute, 0, len(results))
	for _, result := range results {
		if result.AccessMode != helperapi.AccessModeReal || result.RouteState != helperapi.RouteStateActive {
			continue
		}
		view, ok := byKey[accessGrantAccessKey{networkUID: result.NetworkUID, id: result.AccessGrantID}]
		if !ok || view.GatewayPeer == "" {
			continue
		}
		addr, err := netip.ParseAddr(result.AccessAddress)
		if err != nil || !addr.Is4() {
			continue
		}
		gateway, err := peer.Decode(view.GatewayPeer)
		if err != nil {
			continue
		}
		out = append(out, accessGrantRoute{Addr: addr.Unmap(), GatewayPeer: gateway})
	}
	return out
}
