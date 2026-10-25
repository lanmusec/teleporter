package p2p

import (
	"sync"

	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// RelayOnlyGater prevents direct dials to overlay gateway peers while allowing
// their /p2p-circuit addresses. Other peers (the center, relays) are unaffected.
type RelayOnlyGater struct {
	mu       sync.RWMutex
	gateways map[peer.ID]struct{}
}

func NewRelayOnlyGater() *RelayOnlyGater {
	return &RelayOnlyGater{gateways: make(map[peer.ID]struct{})}
}

func (g *RelayOnlyGater) SetGateways(ids []peer.ID) {
	next := make(map[peer.ID]struct{}, len(ids))
	for _, id := range ids {
		if id != "" {
			next[id] = struct{}{}
		}
	}
	g.mu.Lock()
	g.gateways = next
	g.mu.Unlock()
}

func (g *RelayOnlyGater) isGateway(id peer.ID) bool {
	g.mu.RLock()
	_, ok := g.gateways[id]
	g.mu.RUnlock()
	return ok
}

func (g *RelayOnlyGater) isDirectGatewayAddr(id peer.ID, addr ma.Multiaddr) bool {
	if !g.isGateway(id) {
		return false
	}
	_, err := addr.ValueForProtocol(ma.P_CIRCUIT)
	return err != nil
}

func (g *RelayOnlyGater) InterceptPeerDial(peer.ID) bool { return true }

func (g *RelayOnlyGater) InterceptAddrDial(id peer.ID, addr ma.Multiaddr) bool {
	return !g.isDirectGatewayAddr(id, addr)
}

func (g *RelayOnlyGater) InterceptAccept(network.ConnMultiaddrs) bool { return true }

func (g *RelayOnlyGater) InterceptSecured(network.Direction, peer.ID, network.ConnMultiaddrs) bool {
	return true
}

func (g *RelayOnlyGater) InterceptUpgraded(network.Conn) (bool, control.DisconnectReason) {
	return true, 0
}
