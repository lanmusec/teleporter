//go:build windows

package helper

import (
	"fmt"
	"net/netip"
)

// newLocalConflictChecker snapshots the Windows address and route tables once
// per access-grant plan application. Querying the tables per grant would be
// prohibitively slow with up to 1024 grants.
func newLocalConflictChecker(iface string) (conflictChecker, error) {
	info, err := interfaceByAlias(iface)
	if err != nil {
		return nil, fmt.Errorf("net-helper: resolve interface %s: %w", iface, err)
	}
	addrs, err := unicastAddresses()
	if err != nil {
		return nil, fmt.Errorf("net-helper: inspect local addresses: %w", err)
	}
	routes, err := ipRoutes()
	if err != nil {
		return nil, fmt.Errorf("net-helper: inspect local routes: %w", err)
	}
	addrSet := make(map[netip.Addr]struct{}, len(addrs))
	for _, entry := range addrs {
		addrSet[entry.Addr] = struct{}{}
	}
	prefixes := make([]netip.Prefix, 0, len(routes))
	for _, entry := range routes {
		// A default route is intentionally more specific than the helper's /32;
		// routes on our own adapter belong to the active capture.
		if entry.Prefix.Bits() == 0 || entry.LUID == info.LUID {
			continue
		}
		prefixes = append(prefixes, entry.Prefix)
	}
	return func(addr netip.Addr) (bool, error) {
		if _, ok := addrSet[addr]; ok {
			return true, nil
		}
		for _, prefix := range prefixes {
			if prefix.Contains(addr) {
				return true, nil
			}
		}
		return false, nil
	}, nil
}
