package overlayclient

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/lanmusec/teleporter/shared/p2p"
)

func newTestHost(t *testing.T, dir, name string) *p2p.Node {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	node, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(dir, name+".key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("p2p.New: %v", err)
	}
	t.Cleanup(func() { _ = node.Close() })
	return node
}

func TestNewValidation(t *testing.T) {
	dir := t.TempDir()
	node := newTestHost(t, dir, "client")
	if _, err := New(Options{}); err == nil {
		t.Fatal("empty options accepted")
	}
	if _, err := New(Options{Host: node.Host}); err == nil {
		t.Fatal("missing endpoints accepted")
	}
	if _, err := New(Options{Host: node.Host, Endpoints: []string{""}}); err == nil {
		t.Fatal("empty endpoint accepted")
	}
	if _, err := New(Options{Host: node.Host, Endpoints: []string{"/ip4/127.0.0.1/udp/1/quic-v1"}}); err == nil {
		t.Fatal("endpoint without peer id accepted")
	}
}

func TestNewCenterPeer(t *testing.T) {
	dir := t.TempDir()
	node := newTestHost(t, dir, "client")
	center := newTestHost(t, dir, "center")
	endpoint := center.Host.Addrs()[0].String() + "/p2p/" + center.Host.ID().String()
	c, err := New(Options{Host: node.Host, Endpoints: []string{endpoint}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.CenterPeer() != center.Host.ID() {
		t.Fatalf("CenterPeer = %s, want %s", c.CenterPeer(), center.Host.ID())
	}
}
