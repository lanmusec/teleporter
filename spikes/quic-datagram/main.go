// Spike #1: verify that go-libp2p's QUIC transport exposes the underlying
// quic-go connection (network.Conn.As) and that RFC 9221 datagrams can be
// sent/received between two libp2p hosts on a direct QUIC connection.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/quic-go/quic-go"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "spike failed:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	h1, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"))
	if err != nil {
		return fmt.Errorf("create listener host: %w", err)
	}
	defer h1.Close()

	h2, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		return fmt.Errorf("create dialer host: %w", err)
	}
	defer h2.Close()

	fmt.Printf("h1 (listener): %s\n", h1.ID())
	fmt.Printf("h2 (dialer):   %s\n", h2.ID())

	if err := h2.Connect(ctx, peer.AddrInfo{ID: h1.ID(), Addrs: h1.Addrs()}); err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	fmt.Println("connected over QUIC")

	qcSend, err := quicConn(h2, h1.ID())
	if err != nil {
		return fmt.Errorf("dialer side: %w", err)
	}
	qcRecv, err := quicConn(h1, h2.ID())
	if err != nil {
		return fmt.Errorf("listener side: %w", err)
	}
	fmt.Println("extracted *quic.Conn on both sides via network.Conn.As")

	recvCtx, recvCancel := context.WithCancel(ctx)
	defer recvCancel()
	received := make(chan int, 1024)
	go func() {
		for {
			b, err := qcRecv.ReceiveDatagram(recvCtx)
			if err != nil {
				return
			}
			received <- len(b)
		}
	}()

	probe := func(sizes ...int) {
		for _, size := range sizes {
			err := qcSend.SendDatagram(make([]byte, size))
			var tooLarge *quic.DatagramTooLargeError
			switch {
			case err == nil:
				fmt.Printf("  send %6d bytes: ok\n", size)
			case errors.As(err, &tooLarge):
				fmt.Printf("  send %6d bytes: too large (max %d)\n", size, tooLarge.MaxDatagramPayloadSize)
			default:
				fmt.Printf("  send %6d bytes: error: %v\n", size, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	fmt.Println("probe round 1 (right after connect):")
	probe(64, 1000, 1200, 1252, 1300, 1351, 1400, 1452, 1500)

	time.Sleep(2 * time.Second)
	fmt.Println("probe round 2 (after PMTUD settles, loopback MTU 65536):")
	probe(1351, 1400, 1452, 1500, 2000, 8192, 60000, 65000)

	time.Sleep(500 * time.Millisecond)
	recvCancel()

	n, sum := 0, 0
	for {
		select {
		case size, ok := <-received:
			if !ok {
				fmt.Printf("received %d datagrams on listener side, %d bytes total\n", n, sum)
				return nil
			}
			n++
			sum += size
		default:
			fmt.Printf("received %d datagrams on listener side, %d bytes total\n", n, sum)
			return nil
		}
	}
}

func quicConn(h host.Host, remote peer.ID) (*quic.Conn, error) {
	conns := h.Network().ConnsToPeer(remote)
	if len(conns) == 0 {
		return nil, fmt.Errorf("no connection to %s", remote)
	}
	var qc *quic.Conn
	if !conns[0].As(&qc) {
		return nil, errors.New("network.Conn.As(*quic.Conn) returned false (not a QUIC connection)")
	}
	return qc, nil
}
