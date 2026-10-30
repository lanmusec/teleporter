package p2p

import (
	"sync"

	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// OverlayGater controls direct connections to overlay peers. Relay-mode (the
// default) allows only /p2p-circuit paths for peers in the overlay allowlist;
// direct mode permits direct QUIC/TCP connections to the same peers, usually
// after a successful DCUtR upgrade. Peers outside the allowlist are unaffected
// (the center, relays, and clients dialing a gateway).
type OverlayGater struct {
	mu     sync.RWMutex
	peers  map[peer.ID]struct{}
	direct bool
}

// RelayOnlyGater is retained as an alias for existing callers.
type RelayOnlyGater = OverlayGater

func NewOverlayGater(direct bool) *OverlayGater {
	return &OverlayGater{peers: make(map[peer.ID]struct{}), direct: direct}
}

func NewRelayOnlyGater() *OverlayGater {
	return NewOverlayGater(false)
}

// SetOverlayPeers replaces the allowlisted overlay peers.
func (g *OverlayGater) SetOverlayPeers(ids []peer.ID) {
	next := make(map[peer.ID]struct{}, len(ids))
	for _, id := range ids {
		if id != "" {
			next[id] = struct{}{}
		}
	}
	g.mu.Lock()
	g.peers = next
	g.mu.Unlock()
}

// SetGateways is the previous name for SetOverlayPeers.
func (g *OverlayGater) SetGateways(ids []peer.ID) { g.SetOverlayPeers(ids) }

// SetDirect switches between relay-only and opportunistic direct mode.
func (g *OverlayGater) SetDirect(direct bool) {
	g.mu.Lock()
	g.direct = direct
	g.mu.Unlock()
}

func (g *OverlayGater) DirectEnabled() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.direct
}

func (g *OverlayGater) isOverlayPeer(id peer.ID) bool {
	g.mu.RLock()
	_, ok := g.peers[id]
	g.mu.RUnlock()
	return ok
}

func (g *OverlayGater) InterceptPeerDial(peer.ID) bool { return true }

func (g *OverlayGater) InterceptAddrDial(id peer.ID, addr ma.Multiaddr) bool {
	if !g.isOverlayPeer(id) || g.DirectEnabled() {
		return true
	}
	return isCircuitAddr(addr)
}

func (g *OverlayGater) InterceptAccept(network.ConnMultiaddrs) bool { return true }

// InterceptSecured rejects direct inbound connections from allowlisted overlay
// peers in relay-only mode. In direct mode the connection is allowed and the
// data handlers still verify the signed session authorization or site allowlist.
func (g *OverlayGater) InterceptSecured(_ network.Direction, id peer.ID, addrs network.ConnMultiaddrs) bool {
	if !g.isOverlayPeer(id) || g.DirectEnabled() {
		return true
	}
	if addrs == nil {
		return false
	}
	return isCircuitAddr(addrs.RemoteMultiaddr())
}

func isCircuitAddr(addr ma.Multiaddr) bool {
	if addr == nil {
		return false
	}
	_, err := addr.ValueForProtocol(ma.P_CIRCUIT)
	return err == nil
}

func (g *OverlayGater) InterceptUpgraded(network.Conn) (bool, control.DisconnectReason) {
	return true, 0
}
