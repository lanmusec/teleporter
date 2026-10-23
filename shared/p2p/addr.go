package p2p

import (
	"net"

	ma "github.com/multiformats/go-multiaddr"
)

// IsAdvertisableAddr 报告 multiaddr 是否适合对外通告：具体 IP 不得为 loopback
// 或 unspecified；/dns* 等非 IP 地址允许（由 DNS 解析到实际可达地址）。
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
