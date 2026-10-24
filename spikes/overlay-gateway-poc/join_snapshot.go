package main

import (
	"github.com/libp2p/go-libp2p/core/peer"

	tpproto "github.com/lanmusec/teleporter/proto"
)

// sameJoinSnapshot reports whether a re-join kept the TUN-visible VIP, virtual
// prefixes and gateway peers. When true the existing TUN/streams stay valid.
func sameJoinSnapshot(old, new *tpproto.OverlayJoinResponse) bool {
	if old.GetVirtualIp() != new.GetVirtualIp() {
		return false
	}
	oldRoutes := joinRoutePeers(old)
	newRoutes := joinRoutePeers(new)
	if len(oldRoutes) != len(newRoutes) {
		return false
	}
	for prefix, gateway := range oldRoutes {
		if newRoutes[prefix] != gateway {
			return false
		}
	}
	return true
}

func joinRoutePeers(joined *tpproto.OverlayJoinResponse) map[string]string {
	out := make(map[string]string, len(joined.GetRoutes()))
	for _, route := range joined.GetRoutes() {
		gateway := ""
		if candidates := route.GetCandidates(); len(candidates) > 0 {
			gateway = peer.ID(candidates[0].GetPeerId()).String()
		}
		out[route.GetVirtualPrefix()] = gateway
	}
	return out
}
