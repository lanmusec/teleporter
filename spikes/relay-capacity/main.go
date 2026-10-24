// Command relay-capacity measures Circuit Relay v2 throughput/latency for the
// L3 overlay data path (client -> relay -> destination), including multiple
// concurrent streams and optional multi-relay failover.
//
// Loopback results are a functional/overhead baseline, not a WAN prediction.
// Run: go run ./spikes/relay-capacity -relays 1 -streams 8 -bytes 16777216
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/shared/p2p"
)

const streamProto = protocol.ID("/teleporter/relay-capacity/1.0.0")

func main() {
	var (
		relays  = flag.Int("relays", 1, "number of relays (destination reserves on all; client uses the first)")
		streams = flag.Int("streams", 1, "concurrent bulk streams")
		bytes   = flag.Int64("bytes", 16<<20, "bytes per bulk stream")
		frame   = flag.Int("frame", 1350, "bulk frame size in bytes")
		latency = flag.Int("latency", 100, "latency probes")
		timeout = flag.Duration("timeout", 3*time.Minute, "overall timeout")
	)
	flag.Parse()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := run(*relays, *streams, *bytes, *frame, *latency, *timeout, log); err != nil {
		fmt.Fprintln(os.Stderr, "relay-capacity:", err)
		os.Exit(1)
	}
}

func run(relayCount, streams int, bytesPerStream int64, frameSize, latencyProbes int, timeout time.Duration, log *slog.Logger) error {
	if relayCount < 1 || streams < 1 || bytesPerStream <= 0 || frameSize <= 0 || frameSize > 1<<20 {
		return errors.New("invalid flags")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dir, err := os.MkdirTemp("", "relay-capacity-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	fmt.Printf("relays=%d streams=%d frame=%d bytes/stream=%d\n", relayCount, streams, frameSize, bytesPerStream)

	type relayHandle struct {
		node *p2p.Node
		svc  *relayv2.Relay
		info peer.AddrInfo
	}
	var relayHandles []relayHandle
	for i := 0; i < relayCount; i++ {
		node, err := newNode(dir, fmt.Sprintf("relay-%d", i), true, log)
		if err != nil {
			return fmt.Errorf("relay %d: %w", i, err)
		}
		svc, err := newRelayService(node)
		if err != nil {
			node.Close()
			return fmt.Errorf("relay %d service: %w", i, err)
		}
		relayHandles = append(relayHandles, relayHandle{
			node: node,
			svc:  svc,
			info: peer.AddrInfo{ID: node.Host.ID(), Addrs: node.Host.Addrs()},
		})
	}
	defer func() {
		for _, r := range relayHandles {
			if r.svc != nil {
				_ = r.svc.Close()
			}
			if r.node != nil {
				_ = r.node.Close()
			}
		}
	}()

	dst, err := newNode(dir, "destination", false, log)
	if err != nil {
		return err
	}
	defer dst.Close()
	dst.Host.SetStreamHandler(streamProto, handleStream)

	var circuits []string
	for i, r := range relayHandles {
		if _, err := circuitclient.Reserve(ctx, dst.Host, r.info); err != nil {
			return fmt.Errorf("reserve on relay %d: %w", i, err)
		}
		circuit, err := circuitAddr(r.info, dst.Host.ID())
		if err != nil {
			return fmt.Errorf("circuit addr for relay %d: %w", i, err)
		}
		circuits = append(circuits, circuit)
	}

	client, err := newNode(dir, "client", false, log)
	if err != nil {
		return err
	}
	defer client.Close()

	connectCircuit := func(circuit string) error {
		addr, err := ma.NewMultiaddr(circuit)
		if err != nil {
			return err
		}
		ai, err := peer.AddrInfoFromP2pAddr(addr)
		if err != nil {
			return err
		}
		return client.Host.Connect(ctx, *ai)
	}
	if err := connectCircuit(circuits[0]); err != nil {
		return fmt.Errorf("client connect via relay 0: %w", err)
	}
	if err := assertRelayed(client, dst.Host.ID()); err != nil {
		return err
	}

	// Bulk throughput: N concurrent streams, each writes a fixed amount and
	// waits for the destination's ACK.
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runBulk(ctx, client, dst.Host.ID(), bytesPerStream, frameSize, timeout); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		return fmt.Errorf("bulk stream: %w", err)
	}
	elapsed := time.Since(start)
	total := bytesPerStream * int64(streams)
	fmt.Printf("bulk: total=%.2f MiB elapsed=%s throughput=%.2f MiB/s (%.1f Mbit/s)\n",
		float64(total)/(1<<20), elapsed.Round(time.Millisecond),
		float64(total)/(1<<20)/elapsed.Seconds(),
		float64(total)*8/1e6/elapsed.Seconds(),
	)

	// Latency probes on a dedicated stream before any relay teardown.
	rtts, err := runLatency(ctx, client, dst.Host.ID(), latencyProbes, timeout)
	if err != nil {
		return fmt.Errorf("latency: %w", err)
	}
	fmt.Printf("latency: n=%d p50=%s p95=%s max=%s\n",
		len(rtts), percentile(rtts, 0.50), percentile(rtts, 0.95), rtts[len(rtts)-1])

	// Multi-relay failover: close the first relay, clear the dead connection,
	// and reconnect through the destination's second reservation.
	if len(relayHandles) > 1 {
		failoverStart := time.Now()
		_ = relayHandles[0].svc.Close()
		relayHandles[0].svc = nil
		_ = relayHandles[0].node.Close()
		relayHandles[0].node = nil
		_ = client.Host.Network().ClosePeer(dst.Host.ID())

		if err := connectCircuit(circuits[1]); err != nil {
			return fmt.Errorf("client connect via relay 1: %w", err)
		}
		if err := assertRelayed(client, dst.Host.ID()); err != nil {
			return err
		}
		rtt, err := runLatency(ctx, client, dst.Host.ID(), 1, timeout)
		if err != nil {
			return fmt.Errorf("post-failover latency: %w", err)
		}
		fmt.Printf("failover: relay 0 closed, relay 1 ready in %s, rtt=%s\n",
			time.Since(failoverStart).Round(time.Millisecond), rtt[0])
	}
	return nil
}

func newNode(dir, name string, listen bool, log *slog.Logger) (*p2p.Node, error) {
	opts := p2p.Options{
		IdentityKeyPath: filepath.Join(dir, name+".key"),
		Logger:          log,
	}
	if listen {
		opts.ListenAddrs = []string{"/ip4/127.0.0.1/udp/0/quic-v1"}
	} else {
		// Relay-only peers advertise no direct addresses, so the data path
		// cannot silently fall back to a loopback direct connection.
		opts.EnableRelayTransport = true
	}
	return p2p.New(opts)
}

func newRelayService(node *p2p.Node) (*relayv2.Relay, error) {
	res := relayv2.DefaultResources()
	res.MaxReservations = 64
	res.MaxCircuits = 1024
	res.ReservationTTL = time.Hour
	// nil means unlimited circuits; the overlay data path is long-lived and
	// must not be cut by the default fallback-oriented limits.
	res.Limit = nil
	return relayv2.New(node.Host, relayv2.WithResources(res))
}

func circuitAddr(relay peer.AddrInfo, dest peer.ID) (string, error) {
	if len(relay.Addrs) == 0 {
		return "", errors.New("relay has no addresses")
	}
	return relay.Addrs[0].Encapsulate(ma.StringCast(fmt.Sprintf(
		"/p2p/%s/p2p-circuit/p2p/%s", relay.ID, dest,
	))).String(), nil
}

func assertRelayed(client *p2p.Node, dest peer.ID) error {
	conns := client.Host.Network().ConnsToPeer(dest)
	if len(conns) == 0 {
		return errors.New("no connection to destination")
	}
	if _, err := conns[0].RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
		return fmt.Errorf("connection is not relayed: %s", conns[0].RemoteMultiaddr())
	}
	return nil
}

func handleStream(s network.Stream) {
	defer s.Close()
	mode := make([]byte, 1)
	if _, err := io.ReadFull(s, mode); err != nil {
		return
	}
	switch mode[0] {
	case 'B':
		var hdr [12]byte
		if _, err := io.ReadFull(s, hdr[:]); err != nil {
			return
		}
		total := int64(binary.BigEndian.Uint64(hdr[0:8]))
		frame := int(binary.BigEndian.Uint32(hdr[8:12]))
		if total < 0 || frame <= 0 || frame > 1<<20 {
			return
		}
		buf := make([]byte, frame)
		var read int64
		for read < total {
			want := int64(frame)
			if remaining := total - read; remaining < want {
				want = remaining
			}
			if _, err := io.ReadFull(s, buf[:int(want)]); err != nil {
				return
			}
			read += want
		}
		_, _ = s.Write([]byte{1})
	case 'P':
		var lb [4]byte
		for {
			if _, err := io.ReadFull(s, lb[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(lb[:])
			if n == 0 || n > 65535 {
				return
			}
			p := make([]byte, int(n))
			if _, err := io.ReadFull(s, p); err != nil {
				return
			}
			if _, err := s.Write(lb[:]); err != nil {
				return
			}
			if _, err := s.Write(p); err != nil {
				return
			}
		}
	}
}

func runBulk(ctx context.Context, client *p2p.Node, dest peer.ID, total int64, frame int, timeout time.Duration) error {
	s, err := client.Host.NewStream(ctx, dest, streamProto)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(timeout))
	if _, err := s.Write([]byte{'B'}); err != nil {
		return err
	}
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint64(hdr[0:8], uint64(total))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(frame))
	if _, err := s.Write(hdr); err != nil {
		return err
	}
	buf := make([]byte, frame)
	var sent int64
	for sent < total {
		n := int64(frame)
		if remaining := total - sent; remaining < n {
			n = remaining
		}
		if _, err := s.Write(buf[:int(n)]); err != nil {
			return err
		}
		sent += n
	}
	ack := make([]byte, 1)
	_, err = io.ReadFull(s, ack)
	return err
}

func runLatency(ctx context.Context, client *p2p.Node, dest peer.ID, n int, timeout time.Duration) ([]time.Duration, error) {
	s, err := client.Host.NewStream(ctx, dest, streamProto)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(timeout))
	if _, err := s.Write([]byte{'P'}); err != nil {
		return nil, err
	}
	payload := make([]byte, 32)
	out := make([]time.Duration, 0, n)
	var lb [4]byte
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(lb[:], uint32(len(payload)))
		start := time.Now()
		if _, err := s.Write(lb[:]); err != nil {
			return nil, err
		}
		if _, err := s.Write(payload); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(s, lb[:]); err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint32(lb[:])
		if size != uint32(len(payload)) {
			return nil, fmt.Errorf("unexpected payload size %d", size)
		}
		if _, err := io.ReadFull(s, payload); err != nil {
			return nil, err
		}
		out = append(out, time.Since(start))
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(p * float64(len(sorted)-1))
	return sorted[idx]
}
