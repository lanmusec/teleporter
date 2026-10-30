package p2p

import (
	"testing"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

type connAddrs struct {
	local, remote ma.Multiaddr
}

func (c connAddrs) LocalMultiaddr() ma.Multiaddr  { return c.local }
func (c connAddrs) RemoteMultiaddr() ma.Multiaddr { return c.remote }

var _ network.ConnMultiaddrs = connAddrs{}

func TestRelayOnlyGater(t *testing.T) {
	gateway := peer.ID("gateway")
	g := NewRelayOnlyGater()
	g.SetGateways([]peer.ID{gateway})
	direct := ma.StringCast("/ip4/192.0.2.1/udp/4001/quic-v1")
	relayed := ma.StringCast("/ip4/192.0.2.2/udp/4002/quic-v1/p2p-circuit")
	if g.InterceptAddrDial(gateway, direct) {
		t.Fatal("direct gateway address should be denied")
	}
	if !g.InterceptAddrDial(gateway, relayed) {
		t.Fatal("relayed gateway address should be allowed")
	}
	if !g.InterceptAddrDial(peer.ID("center"), direct) {
		t.Fatal("non-gateway direct address should be allowed")
	}
	if g.InterceptSecured(network.DirInbound, gateway, connAddrs{local: direct, remote: direct}) {
		t.Fatal("direct inbound connection from a gateway should be denied")
	}
	if !g.InterceptSecured(network.DirInbound, gateway, connAddrs{local: direct, remote: relayed}) {
		t.Fatal("relayed inbound connection from a gateway should be allowed")
	}
	if !g.InterceptSecured(network.DirInbound, peer.ID("client"), connAddrs{local: direct, remote: direct}) {
		t.Fatal("direct inbound connection from a non-gateway should be allowed")
	}

	g.SetDirect(true)
	if !g.InterceptAddrDial(gateway, direct) {
		t.Fatal("direct gateway address should be allowed in direct mode")
	}
	if !g.InterceptSecured(network.DirInbound, gateway, connAddrs{local: direct, remote: direct}) {
		t.Fatal("direct inbound connection from a gateway should be allowed in direct mode")
	}
	g.SetDirect(false)
	if g.InterceptAddrDial(gateway, direct) {
		t.Fatal("direct gateway address should be denied after returning to relay-only")
	}
}
