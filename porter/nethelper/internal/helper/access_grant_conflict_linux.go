//go:build linux

package helper

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

const routeProbeTimeout = 3 * time.Second

type kernelRoute struct {
	Dst string `json:"dst"`
	Dev string `json:"dev"`
}

// newLocalConflictChecker returns a checker for the helper's own TUN. Linux
// probes the kernel per address; the number of access grants is capped at 1024.
func newLocalConflictChecker(iface string) (conflictChecker, error) {
	return func(addr netip.Addr) (bool, error) {
		return localRouteConflict(addr, iface)
	}, nil
}

// localRouteConflict reports whether a real access-grant /32 is already owned by a
// non-default route or a local interface address. A default route is not a
// conflict: the helper's access-grant /32 is intentionally more specific. Routes on
// our own TUN (including routes from a previous plan) do not count.
func localRouteConflict(addr netip.Addr, iface string) (bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	for _, raw := range addrs {
		prefix, err := netip.ParsePrefix(raw.String())
		if err == nil && prefix.Addr().Unmap() == addr {
			return true, nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), routeProbeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "show", "match", addr.String()+"/32").Output()
	if err != nil {
		return false, fmt.Errorf("ip route show match %s: %w", addr, err)
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		return false, nil
	}
	var routes []kernelRoute
	if err := json.Unmarshal(out, &routes); err != nil {
		return false, fmt.Errorf("parse ip route JSON: %w", err)
	}
	for _, route := range routes {
		dst := strings.TrimSpace(route.Dst)
		if dst == "" || dst == "default" || dst == "0.0.0.0/0" {
			continue
		}
		if iface != "" && route.Dev == iface {
			continue
		}
		return true, nil
	}
	return false, nil
}
