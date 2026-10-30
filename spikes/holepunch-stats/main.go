// Command holepunch-stats measures the direct-connection success rate and
// latency of DCUtR hole punching.
//
// On loopback there is no NAT in the way, so hole punching succeeds immediately
// and the output is a functional baseline (validating the signaling path).
// Direct-connection rates under real NAT conditions require a netns environment;
// the corresponding script exists only in the archived ref `proxy-stack-05dfd46`
// at test/netns/holepunch-acceptance.sh.
//
// Usage: go run ./spikes/holepunch-stats -n 10
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/shared/p2p"
)

func main() {
	n := flag.Int("n", 10, "number of attempts")
	timeout := flag.Duration("timeout", 15*time.Second, "per-attempt hole punch timeout")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if err := run(*n, *timeout, log); err != nil {
		fmt.Fprintln(os.Stderr, "failed:", err)
		os.Exit(1)
	}
}

func run(n int, timeout time.Duration, log *slog.Logger) error {
	dir, err := os.MkdirTemp("", "holepunch-stats-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	relayNode, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(dir, "relay.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          log,
	})
	if err != nil {
		return fmt.Errorf("relay node: %w", err)
	}
	defer relayNode.Close()
	rsvc, err := relayv2.New(relayNode.Host, relayv2.WithResources(relayv2.DefaultResources()))
	if err != nil {
		return fmt.Errorf("relay service: %w", err)
	}
	defer rsvc.Close()
	relay := peer.AddrInfo{ID: relayNode.Host.ID(), Addrs: relayNode.Host.Addrs()}

	var durations []time.Duration
	successes := 0
	for i := 1; i <= n; i++ {
		d, ok, err := attempt(dir, i, relay, timeout, log)
		if err != nil {
			fmt.Printf("attempt %2d: setup error: %v\n", i, err)
			continue
		}
		if ok {
			successes++
			durations = append(durations, d)
			fmt.Printf("attempt %2d: direct upgrade in %v\n", i, d)
		} else {
			fmt.Printf("attempt %2d: punch failed (timeout %v), relay kept\n", i, timeout)
		}
	}

	fmt.Printf("\nattempts=%d success=%d rate=%.0f%%\n", n, successes, 100*float64(successes)/float64(n))
	if len(durations) > 0 {
		sort.Slice(durations, func(a, b int) bool { return durations[a] < durations[b] })
		fmt.Printf("direct upgrade time: p50=%v p95=%v max=%v\n",
			percentile(durations, 0.5), percentile(durations, 0.95), durations[len(durations)-1])
	}
	return nil
}

func attempt(dir string, i int, relay peer.AddrInfo, timeout time.Duration, log *slog.Logger) (time.Duration, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+10*time.Second)
	defer cancel()

	mkNode := func(name string) (*p2p.Node, func(), error) {
		node, err := p2p.New(p2p.Options{
			IdentityKeyPath: filepath.Join(dir, fmt.Sprintf("%s-%d.key", name, i)),
			ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
			Logger:          log,
		})
		if err != nil {
			return nil, nil, err
		}
		closePunch, err := node.AttachHolePunchService(log, nil)
		if err != nil {
			node.Close()
			return nil, nil, err
		}
		return node, func() { closePunch(); node.Close() }, nil
	}

	b, closeB, err := mkNode("b")
	if err != nil {
		return 0, false, err
	}
	defer closeB()
	a, closeA, err := mkNode("a")
	if err != nil {
		return 0, false, err
	}
	defer closeA()

	if _, err := circuitclient.Reserve(ctx, b.Host, relay); err != nil {
		return 0, false, fmt.Errorf("reserve: %w", err)
	}

	circuit := relay.Addrs[0].Encapsulate(ma.StringCast(fmt.Sprintf("/p2p/%s/p2p-circuit/p2p/%s", relay.ID, b.Host.ID())))
	addr, err := peer.AddrInfoFromP2pAddr(circuit)
	if err != nil {
		return 0, false, err
	}
	if err := a.Host.Connect(ctx, *addr); err != nil {
		return 0, false, fmt.Errorf("connect via circuit: %w", err)
	}

	start := time.Now()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, c := range a.Host.Network().ConnsToPeer(b.Host.ID()) {
			if _, err := c.RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err == nil {
				continue
			}
			return time.Since(start), true, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return 0, false, nil
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(p * float64(len(sorted)-1))
	return sorted[idx]
}
