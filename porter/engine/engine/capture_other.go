//go:build !linux

package engine

import (
	"errors"
	"net/netip"
)

func createCapture(name string, vip netip.Addr, prefixes []netip.Prefix, mtu int) (packetCapture, error) {
	return nil, errors.New("engine: built-in capture is only available on Linux; use the privileged net-helper")
}
