package p2p

import (
	"testing"

	ma "github.com/multiformats/go-multiaddr"
)

func TestRelayedMultiaddr(t *testing.T) {
	relay := ma.StringCast("/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWLDeNDaaWFQUVcZPCbGKtvcZcJ55LG6p1xt1AE1DHQqJi/p2p-circuit")
	if _, err := relay.ValueForProtocol(ma.P_CIRCUIT); err != nil {
		t.Fatalf("expected p2p-circuit: %v", err)
	}
}
