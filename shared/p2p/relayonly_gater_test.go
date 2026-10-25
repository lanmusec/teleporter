package p2p

import (
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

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
}
