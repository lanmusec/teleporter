package gateway

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/shared/p2p"
)

func testLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newRelayHost(t *testing.T) *p2p.Node {
	t.Helper()
	n, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "relay.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testLog(),
	})
	if err != nil {
		t.Fatalf("relay host: %v", err)
	}
	t.Cleanup(func() { n.Close() })

	res := relayv2.DefaultResources()
	res.MaxReservations = 1
	res.ReservationTTL = time.Minute
	res.Limit = &relayv2.RelayLimit{Duration: time.Minute, Data: 1 << 20}
	svc, err := relayv2.New(n.Host, relayv2.WithResources(res))
	if err != nil {
		t.Fatalf("relay service: %v", err)
	}
	t.Cleanup(func() { svc.Close() })
	return n
}

func newGatewayNode(t *testing.T) *p2p.Node {
	t.Helper()
	n, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "gw.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testLog(),
	})
	if err != nil {
		t.Fatalf("gateway host: %v", err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func relayInfo(n *p2p.Node) peer.AddrInfo {
	return peer.AddrInfo{ID: n.Host.ID(), Addrs: n.Host.Addrs()}
}

func TestCircuitReservationQuotaAndPing(t *testing.T) {
	relayNode := newRelayHost(t)
	relayAi := relayInfo(relayNode)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	gwB := newGatewayNode(t)
	res, err := circuitclient.Reserve(ctx, gwB.Host, relayAi)
	if err != nil {
		t.Fatalf("reserve for gateway B: %v", err)
	}
	if !res.Expiration.After(time.Now()) {
		t.Fatalf("reservation already expired: %v", res.Expiration)
	}

	gwC := newGatewayNode(t)
	if _, err := circuitclient.Reserve(ctx, gwC.Host, relayAi); err == nil {
		t.Fatal("expected reservation quota rejection for second reserver")
	}

	gwA := newGatewayNode(t)
	target, err := ma.NewMultiaddr(circuitAddrs(gwB.Host.ID(), relayAi)[0])
	if err != nil {
		t.Fatal(err)
	}
	ai, err := peer.AddrInfoFromP2pAddr(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := gwA.Host.Connect(ctx, *ai); err != nil {
		t.Fatalf("connect to B via circuit: %v", err)
	}

	conns := gwA.Host.Network().ConnsToPeer(gwB.Host.ID())
	if len(conns) == 0 {
		t.Fatal("no connection to B")
	}
	if _, err := conns[0].RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
		t.Fatalf("connection is not relayed: %s", conns[0].RemoteMultiaddr())
	}
	if !conns[0].Stat().Limited {
		t.Fatal("relayed connection must be marked limited")
	}

	pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
	defer pcancel()
	pres := <-gwA.Ping.Ping(pctx, gwB.Host.ID())
	if pres.Error != nil {
		t.Fatalf("ping via circuit: %v", pres.Error)
	}
	if pres.RTT <= 0 {
		t.Fatalf("rtt = %v", pres.RTT)
	}
}

func TestWaitRelayReservation(t *testing.T) {
	relayID := testPeerID(t)

	t.Run("refresh timer", func(t *testing.T) {
		lost, ok := waitRelayReservation(context.Background(),
			func(peer.ID) network.Connectedness { return network.Connected },
			relayID, 20*time.Millisecond, 5*time.Millisecond)
		if lost || !ok {
			t.Fatalf("waitRelayReservation = lost %v ok %v, want false true", lost, ok)
		}
	})

	t.Run("relay disconnect", func(t *testing.T) {
		var calls atomic.Int32
		lost, ok := waitRelayReservation(context.Background(),
			func(peer.ID) network.Connectedness {
				if calls.Add(1) >= 2 {
					return network.NotConnected
				}
				return network.Connected
			},
			relayID, time.Hour, time.Millisecond)
		if !lost || !ok {
			t.Fatalf("waitRelayReservation = lost %v ok %v, want true true", lost, ok)
		}
	})

	t.Run("context canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		lost, ok := waitRelayReservation(ctx,
			func(peer.ID) network.Connectedness { return network.Connected },
			relayID, time.Hour, time.Millisecond)
		if lost || ok {
			t.Fatalf("waitRelayReservation = lost %v ok %v, want false false", lost, ok)
		}
	})
}

func TestCircuitAddrsFormat(t *testing.T) {
	self := testPeerID(t)
	relayID := testPeerID(t)
	addr, err := ma.NewMultiaddr("/ip4/203.0.113.9/udp/4001/quic-v1")
	if err != nil {
		t.Fatal(err)
	}
	got := circuitAddrs(self, peer.AddrInfo{ID: relayID, Addrs: []ma.Multiaddr{addr}})
	want := "/ip4/203.0.113.9/udp/4001/quic-v1/p2p/" + relayID.String() + "/p2p-circuit/p2p/" + self.String()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("circuitAddrs = %v, want [%s]", got, want)
	}
}

func testPeerID(t *testing.T) peer.ID {
	t.Helper()
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
