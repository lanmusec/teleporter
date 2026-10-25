package relaysel

import (
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	relayA = "12D3KooWLDeNDaaWFQUVcZPCbGKtvcZcJ55LG6p1xt1AE1DHQqJi"
	relayB = "12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust"
)

func TestBuild(t *testing.T) {
	gw, err := peer.Decode(relayA)
	if err != nil {
		t.Fatal(err)
	}
	raw := "/ip4/203.0.113.7/udp/4001/quic-v1/p2p/" + relayB
	got, err := Build(gw, []string{raw, raw})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("candidates = %d, want 1 (dedupe)", len(got))
	}
	if got[0].Relay != raw {
		t.Fatalf("relay = %q", got[0].Relay)
	}
	if got[0].RelayInfo.ID.String() != relayB {
		t.Fatalf("relay peer = %s", got[0].RelayInfo.ID)
	}
	wantCircuit := raw + "/p2p-circuit/p2p/" + gw.String()
	if got[0].Circuit != wantCircuit {
		t.Fatalf("circuit = %q, want %q", got[0].Circuit, wantCircuit)
	}
}

func TestBuildRejects(t *testing.T) {
	gw, _ := peer.Decode(relayA)
	for _, tt := range []struct {
		name string
		gw   peer.ID
		ra   []string
		want string
	}{
		{"no gateway", "", []string{"/ip4/1.2.3.4/tcp/1/p2p/" + relayB}, "gateway"},
		{"no relays", gw, nil, "no relay"},
		{"missing peer", gw, []string{"/ip4/203.0.113.7/udp/4001/quic-v1"}, "/p2p/"},
		{"bad addr", gw, []string{"not-a-multiaddr"}, "relay"},
		{"empty", gw, []string{""}, "empty"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Build(tt.gw, tt.ra)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Build = %v, want %q", err, tt.want)
			}
		})
	}
}
