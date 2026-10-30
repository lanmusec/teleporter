package p2p

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
)

func testSlog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newPunchNode(t *testing.T) *Node {
	t.Helper()
	return newGatedPunchNode(t, nil)
}

func newGatedPunchNode(t *testing.T, gater connmgr.ConnectionGater) *Node {
	t.Helper()
	n, err := New(Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "n.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testSlog(),
		ConnectionGater: gater,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func attachPunch(t *testing.T, n *Node, addrs func() []ma.Multiaddr) {
	t.Helper()
	closeFn, err := n.AttachHolePunchService(testSlog(), addrs)
	if err != nil {
		t.Fatalf("attach holepunch: %v", err)
	}
	t.Cleanup(closeFn)
	waitUntil(t, 5*time.Second, func() bool {
		for _, p := range n.Host.Mux().Protocols() {
			if p == holepunch.Protocol {
				return true
			}
		}
		return false
	}, "holepunch service did not register")
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(msg)
}

func directConn(h host.Host, p peer.ID) network.Conn {
	for _, c := range h.Network().ConnsToPeer(p) {
		if _, err := c.RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
			return c
		}
	}
	return nil
}

func hasDirectConn(h host.Host, p peer.ID) bool {
	return directConn(h, p) != nil
}

func circuitAddrFor(relay peer.AddrInfo, target peer.ID) ma.Multiaddr {
	return relay.Addrs[0].Encapsulate(ma.StringCast(fmt.Sprintf("/p2p/%s/p2p-circuit/p2p/%s", relay.ID, target)))
}

func newRelayNode(t *testing.T) (peer.AddrInfo, *relayv2.Relay) {
	t.Helper()
	n := newPunchNode(t)
	svc, err := relayv2.New(n.Host, relayv2.WithResources(relayv2.DefaultResources()))
	if err != nil {
		t.Fatalf("relay service: %v", err)
	}
	t.Cleanup(func() { svc.Close() })
	return peer.AddrInfo{ID: n.Host.ID(), Addrs: n.Host.Addrs()}, svc
}

func connectViaCircuit(t *testing.T, ctx context.Context, dialer *Node, relay peer.AddrInfo, target peer.ID) {
	t.Helper()
	addr, err := peer.AddrInfoFromP2pAddr(circuitAddrFor(relay, target))
	if err != nil {
		t.Fatal(err)
	}
	if err := dialer.Host.Connect(ctx, *addr); err != nil {
		t.Fatalf("connect via circuit: %v", err)
	}
	conns := dialer.Host.Network().ConnsToPeer(target)
	if len(conns) == 0 {
		t.Fatal("no connection after circuit connect")
	}
	if _, err := conns[0].RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
		t.Fatalf("initial connection should be relayed: %s", conns[0].RemoteMultiaddr())
	}
}

func TestHolePunchOverRelayUpgradesToDirect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	relay, _ := newRelayNode(t)

	b := newPunchNode(t)
	attachPunch(t, b, nil)
	a := newPunchNode(t)
	attachPunch(t, a, nil)

	if _, err := circuitclient.Reserve(ctx, b.Host, relay); err != nil {
		t.Fatalf("reserve for gateway B: %v", err)
	}
	connectViaCircuit(t, ctx, a, relay, b.Host.ID())

	start := time.Now()
	waitUntil(t, 25*time.Second, func() bool { return hasDirectConn(a.Host, b.Host.ID()) },
		"expected direct upgrade via DCUtR (relay signaling)")
	t.Logf("direct upgrade after %v", time.Since(start))

	pres := <-a.Ping.Ping(ctx, b.Host.ID())
	if pres.Error != nil {
		t.Fatalf("ping after upgrade: %v", pres.Error)
	}
}

// denyDirectGater allows only inbound connections via relay (p2p-circuit),
// simulating strict NAT / a firewall: hole-punched direct inbound connections
// are rejected, while relay connections are unaffected.
type denyDirectGater struct{}

func (denyDirectGater) InterceptPeerDial(peer.ID) bool               { return true }
func (denyDirectGater) InterceptAddrDial(peer.ID, ma.Multiaddr) bool { return true }
func (denyDirectGater) InterceptSecured(network.Direction, peer.ID, network.ConnMultiaddrs) bool {
	return true
}
func (denyDirectGater) InterceptUpgraded(network.Conn) (bool, control.DisconnectReason) {
	return true, 0
}
func (denyDirectGater) InterceptAccept(cm network.ConnMultiaddrs) bool {
	_, err := cm.RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT)
	return err == nil
}

func TestHolePunchFailureKeepsRelayPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	relay, _ := newRelayNode(t)

	// Both sides reject direct inbound connections, so hole punching must fail;
	// verify the relay path survives
	gater := denyDirectGater{}
	b := newGatedPunchNode(t, gater)
	attachPunch(t, b, nil)
	a := newGatedPunchNode(t, gater)
	attachPunch(t, a, nil)

	if _, err := circuitclient.Reserve(ctx, b.Host, relay); err != nil {
		t.Fatalf("reserve for gateway B: %v", err)
	}
	connectViaCircuit(t, ctx, a, relay, b.Host.ID())

	pres := <-a.Ping.Ping(ctx, b.Host.ID())
	if pres.Error != nil {
		t.Fatalf("ping over relay: %v", pres.Error)
	}

	// Give hole-punch attempts time to fail; no direct connection may appear meanwhile
	time.Sleep(6 * time.Second)
	if c := directConn(a.Host, b.Host.ID()); c != nil {
		t.Fatalf("unexpected direct connection: %s", c.RemoteMultiaddr())
	}

	pres = <-a.Ping.Ping(ctx, b.Host.ID())
	if pres.Error != nil {
		t.Fatalf("relay path must survive hole punch failure: %v", pres.Error)
	}
}

func TestSlogTracer(t *testing.T) {
	var buf bytes.Buffer
	tr := &slogTracer{log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	remote := peer.ID("remote-peer")

	tr.Trace(&holepunch.Event{Remote: remote, Evt: &holepunch.StartHolePunchEvt{
		RemoteAddrs: []string{"/ip4/203.0.114.7/udp/1/quic-v1"}, RTT: time.Millisecond,
	}})
	tr.Trace(&holepunch.Event{Remote: remote, Evt: &holepunch.EndHolePunchEvt{
		Success: true, EllapsedTime: 5 * time.Millisecond,
	}})
	tr.Trace(&holepunch.Event{Remote: remote, Evt: &holepunch.EndHolePunchEvt{
		Success: false, EllapsedTime: 9 * time.Millisecond, Error: "dial timeout",
	}})
	tr.Trace(&holepunch.Event{Remote: remote, Evt: &holepunch.HolePunchAttemptEvt{Attempt: 1}})
	tr.Trace(&holepunch.Event{Remote: remote, Evt: &holepunch.ProtocolErrorEvt{Error: "boom"}})

	out := buf.String()
	for _, want := range []string{
		"holepunch started",
		"holepunch succeeded (direct upgrade)",
		"holepunch failed (keeping relay path)",
		"dial timeout",
		"holepunch attempt",
		"holepunch protocol error",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("tracer output missing %q:\n%s", want, out)
		}
	}
}
