package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

type fakeTransport struct {
	calls     [][]string
	directErr error
	relayErr  error
}

func (f *fakeTransport) Connect(_ context.Context, _ peer.ID, addrs []string) error {
	f.calls = append(f.calls, addrs)
	if len(addrs) > 0 && addrs[0] == "direct" {
		return f.directErr
	}
	return f.relayErr
}

func (f *fakeTransport) OpenStream(context.Context, peer.ID, string) (network.Stream, error) {
	return nil, errors.New("unused")
}

func TestConnectGatewayFallsBackToRelay(t *testing.T) {
	ft := &fakeTransport{directErr: errors.New("direct failed")}
	d := &Dialer{transport: ft, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	gw := &Gateway{PeerID: peer.ID("gw"), Addrs: []string{"direct"}, RelayAddrs: []string{"relay"}}
	if err := d.connectGateway(context.Background(), gw); err != nil {
		t.Fatalf("connect via relay: %v", err)
	}
	if len(ft.calls) != 2 || ft.calls[0][0] != "direct" || ft.calls[1][0] != "relay" {
		t.Fatalf("connection attempts = %v", ft.calls)
	}
}

func TestConnectGatewayBothFail(t *testing.T) {
	ft := &fakeTransport{directErr: errors.New("direct failed"), relayErr: errors.New("relay failed")}
	d := &Dialer{transport: ft, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	gw := &Gateway{PeerID: peer.ID("gw"), Addrs: []string{"direct"}, RelayAddrs: []string{"relay"}}
	if err := d.connectGateway(context.Background(), gw); err == nil {
		t.Fatal("expected failure when direct and relay both fail")
	}
}
