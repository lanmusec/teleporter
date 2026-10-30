package transport

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/shared/p2p"
)

const testProtocol = "/tporter/test/1.0.0"

// The engine has no listen addresses, so data-plane connections that reach a
// gateway through a relay are marked limited by libp2p and opening streams on
// them is denied by default. The test must confirm the connection is really a
// limited relay connection; otherwise a direct connection would mask a
// regression where OpenStream omits WithAllowLimitedConn.
func TestOpenStreamOverLimitedRelay(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	relayHost, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	if err != nil {
		t.Fatalf("create relay host: %v", err)
	}
	t.Cleanup(func() { _ = relayHost.Close() })
	rly, err := relayv2.New(relayHost)
	if err != nil {
		t.Fatalf("create relay service: %v", err)
	}
	t.Cleanup(func() { _ = rly.Close() })

	// The target simulates a gateway: it reserves a relay slot without listening, so the client can only reach it through the relay.
	target, err := p2p.New(p2p.Options{
		IdentityKeyPath:      filepath.Join(t.TempDir(), "target.key"),
		Logger:               log,
		EnableRelayTransport: true,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	t.Cleanup(func() { _ = target.Close() })
	target.Host.SetStreamHandler(libp2pprotocol.ID(testProtocol), func(s network.Stream) {
		defer s.Close()
		_, _ = s.Write([]byte("ok"))
	})

	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(priv, log)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	relay := peer.AddrInfo{ID: relayHost.ID(), Addrs: relayHost.Addrs()}
	if _, err := circuitclient.Reserve(ctx, target.Host, relay); err != nil {
		t.Fatalf("reserve relay: %v", err)
	}
	circuit := relayHost.Addrs()[0].Encapsulate(ma.StringCast(fmt.Sprintf(
		"/p2p/%s/p2p-circuit/p2p/%s", relayHost.ID(), target.Host.ID())))
	if err := client.Connect(ctx, target.Host.ID(), []string{circuit.String()}); err != nil {
		t.Fatalf("connect via relay: %v", err)
	}

	limited := false
	for _, conn := range client.node.Host.Network().ConnsToPeer(target.Host.ID()) {
		if conn.Stat().Limited {
			limited = true
		}
	}
	if !limited {
		t.Fatal("connection to target is not a limited relay connection")
	}

	stream, err := client.OpenStream(ctx, target.Host.ID(), testProtocol)
	if err != nil {
		t.Fatalf("OpenStream over limited relay connection: %v", err)
	}
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if string(got) != "ok" {
		t.Fatalf("stream payload = %q, want ok", got)
	}
}
