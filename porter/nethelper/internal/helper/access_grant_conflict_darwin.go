//go:build darwin

package helper

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

const routeProbeTimeout = 3 * time.Second

// newLocalConflictChecker returns a checker for the helper's own utun. macOS
// probes the kernel per address; the number of access grants is capped at 1024.
func newLocalConflictChecker(iface string) (conflictChecker, error) {
	return func(addr netip.Addr) (bool, error) {
		return localRouteConflict(addr, iface)
	}, nil
}

// localRouteConflict reports whether a real access-grant /32 is already owned by a
// non-default route or a local interface address. A default route is not a
// conflict: the helper's access-grant /32 is intentionally more specific. Routes on
// our own utun (including routes from a previous plan) do not count.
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
	out, err := exec.CommandContext(ctx, darwinRoute, "-n", "get", addr.String()).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "not in table") {
			return false, nil
		}
		return false, fmt.Errorf("route get %s: %w: %s", addr, err, strings.TrimSpace(string(out)))
	}
	var destination, dev string
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "destination":
			destination = strings.TrimSpace(value)
		case "interface":
			dev = strings.TrimSpace(value)
		}
	}
	if destination == "" || destination == "default" {
		return false, nil
	}
	if iface != "" && dev == iface {
		return false, nil
	}
	return true, nil
}
