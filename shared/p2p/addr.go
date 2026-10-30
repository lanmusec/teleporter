package p2p

import (
	"net"

	ma "github.com/multiformats/go-multiaddr"
)

// IsAdvertisableAddr reports whether a multiaddr is suitable for external
// advertisement: a concrete IP must not be loopback or unspecified; non-IP
// addresses such as /dns* are allowed (DNS resolves them to a reachable address).
func IsAdvertisableAddr(a ma.Multiaddr) bool {
	for _, proto := range []int{ma.P_IP4, ma.P_IP6} {
		raw, err := a.ValueForProtocol(proto)
		if err != nil {
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			return false
		}
		return !ip.IsLoopback() && !ip.IsUnspecified()
	}
	return true
}
