package engine

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/shared/helperapi"
)

type targetAccessKey struct {
	networkUID uint64
	id         uint64
}

func targetKeyForView(view TargetView) targetAccessKey {
	return targetAccessKey{networkUID: view.NetworkUID, id: view.ID}
}

// targetRouteCounts summarizes the effective target access state exposed in
// engine status. Pending routes are counted nowhere; they only exist while the
// helper decision is outstanding.
func targetRouteCounts(targets []TargetView) (realRoutes, virtualRoutes, fallbacks, failures, conflicts int) {
	for _, target := range targets {
		if target.Conflict {
			conflicts++
		}
		switch target.RouteState {
		case helperapi.RouteStateActive:
			switch target.AccessMode {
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

func targetKeyForPlan(plan helperapi.TargetRoutePlan) targetAccessKey {
	return targetAccessKey{networkUID: plan.NetworkUID, id: plan.TargetID}
}

func targetRoutePlans(views []TargetView) []helperapi.TargetRoutePlan {
	out := make([]helperapi.TargetRoutePlan, 0, len(views))
	for _, view := range views {
		plan := helperapi.TargetRoutePlan{
			TargetID: view.ID, NetworkUID: view.NetworkUID,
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

// validateTargetResults checks helper output against the plans it was given.
// Every returned result must describe a planned target and use exactly the
// planned virtual or real address. If strict is true, every plan must have a
// result so a partial helper reply cannot silently expose stale access state.
func validateTargetResults(plans []helperapi.TargetRoutePlan, results []helperapi.TargetRouteResult, strict bool) error {
	byKey := make(map[targetAccessKey]helperapi.TargetRoutePlan, len(plans))
	for _, plan := range plans {
		key := targetKeyForPlan(plan)
		if _, exists := byKey[key]; exists {
			return fmt.Errorf("engine: duplicate target plan %d in network %d", plan.TargetID, plan.NetworkUID)
		}
		byKey[key] = plan
	}
	seen := make(map[targetAccessKey]struct{}, len(results))
	for _, result := range results {
		key := targetAccessKey{networkUID: result.NetworkUID, id: result.TargetID}
		plan, ok := byKey[key]
		if !ok {
			return fmt.Errorf("engine: net-helper returned unknown target %d in network %d", result.TargetID, result.NetworkUID)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("engine: net-helper returned duplicate target %d in network %d", result.TargetID, result.NetworkUID)
		}
		seen[key] = struct{}{}
		if result.RouteState == helperapi.RouteStateUnavailable {
			continue
		}
		if result.RouteState != helperapi.RouteStateActive && result.RouteState != helperapi.RouteStateFallback {
			return fmt.Errorf("engine: target %d has invalid route state %q", result.TargetID, result.RouteState)
		}
		access, err := netip.ParseAddr(strings.TrimSpace(result.AccessAddress))
		if err != nil || !access.Is4() {
			return fmt.Errorf("engine: target %d access address %q is not IPv4", result.TargetID, result.AccessAddress)
		}
		access = access.Unmap()
		virtual, _ := netip.ParseAddr(plan.VirtualAddress)
		switch result.AccessMode {
		case helperapi.AccessModeVirtual:
			if access != virtual.Unmap() {
				return fmt.Errorf("engine: target %d virtual access address %s does not match plan %s", result.TargetID, access, virtual)
			}
			if !plan.PreferVirtual && result.RouteState != helperapi.RouteStateFallback {
				return fmt.Errorf("engine: target %d fell back to virtual without fallback state", result.TargetID)
			}
		case helperapi.AccessModeReal:
			real, err := netip.ParseAddr(plan.RealAddress)
			if plan.PreferVirtual || err != nil || !real.Is4() || access != real.Unmap() {
				return fmt.Errorf("engine: target %d returned an unplanned real access address %s", result.TargetID, access)
			}
			if result.RouteState != helperapi.RouteStateActive {
				return fmt.Errorf("engine: target %d real access is not active", result.TargetID)
			}
		default:
			return fmt.Errorf("engine: target %d has invalid access mode %q", result.TargetID, result.AccessMode)
		}
	}
	if strict {
		for key := range byKey {
			if _, ok := seen[key]; !ok {
				return fmt.Errorf("engine: net-helper omitted target %d in network %d", key.id, key.networkUID)
			}
		}
	}
	return nil
}

// synthesizeVirtualResults is used when the local capture cannot install real
// target routes (legacy helper, headless capture or capture disabled). The
// virtual address remains reachable through the base overlay route.
func synthesizeVirtualResults(views []TargetView, fallbackReason string) []helperapi.TargetRouteResult {
	out := make([]helperapi.TargetRouteResult, 0, len(views))
	for _, view := range views {
		result := helperapi.TargetRouteResult{
			TargetID: view.ID, NetworkUID: view.NetworkUID,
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

// overlayTargetViews overlays helper-selected access state onto the center
// recommendation for display and the engine status contract.
func overlayTargetViews(views []TargetView, results []helperapi.TargetRouteResult) []TargetView {
	byKey := make(map[targetAccessKey]helperapi.TargetRouteResult, len(results))
	for _, result := range results {
		byKey[targetAccessKey{networkUID: result.NetworkUID, id: result.TargetID}] = result
	}
	out := append([]TargetView(nil), views...)
	for i := range out {
		result, ok := byKey[targetKeyForView(out[i])]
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

// activeTargetRoutes maps helper-approved real /32s to their owner gateway.
// Virtual targets already route through the base overlay prefixes.
func activeTargetRoutes(views []TargetView, results []helperapi.TargetRouteResult) []targetRoute {
	byKey := make(map[targetAccessKey]TargetView, len(views))
	for _, view := range views {
		byKey[targetKeyForView(view)] = view
	}
	out := make([]targetRoute, 0, len(results))
	for _, result := range results {
		if result.AccessMode != helperapi.AccessModeReal || result.RouteState != helperapi.RouteStateActive {
			continue
		}
		view, ok := byKey[targetAccessKey{networkUID: result.NetworkUID, id: result.TargetID}]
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
		out = append(out, targetRoute{Addr: addr.Unmap(), GatewayPeer: gateway})
	}
	return out
}
