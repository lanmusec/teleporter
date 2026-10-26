//go:build !linux && !darwin

package helper

import (
	"errors"
	"net/netip"
)

func localRouteConflict(addr netip.Addr, iface string) (bool, error) {
	return false, errors.New("net-helper: target route selection is not implemented on this platform")
}
