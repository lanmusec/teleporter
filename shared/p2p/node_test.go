package p2p

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	swarm "github.com/libp2p/go-libp2p/p2p/net/swarm"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	testListen    = "/ip4/127.0.0.1/udp/0/quic-v1"
	testTCPListen = "/ip4/127.0.0.1/tcp/0"
)

func newTestNode(t *testing.T, keyPath string, addrs []string, pskPath string) *Node {
	t.Helper()
	n, err := New(Options{
		IdentityKeyPath:   keyPath,
		ListenAddrs:       addrs,
		PrivateNetworkKey: pskPath,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func TestInMemoryIdentity(t *testing.T) {
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	want, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatalf("peer id: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "unused.key")
	n, err := New(Options{
		IdentityKey:     priv,
		IdentityKeyPath: keyPath,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	defer n.Close()
	if n.Host.ID() != want {
		t.Fatalf("peer id = %s, want %s", n.Host.ID(), want)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("in-memory identity must not touch key file: %v", err)
	}
}

func TestMissingIdentityRejected(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("expected error without identity key or path")
	}
}

func TestIdentityPersistence(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "node.key")

	n1 := newTestNode(t, keyPath, nil, "")
	id1 := n1.Host.ID()
	n1.Close()

	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("key file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file perm = %o, want 600", perm)
	}

	n2 := newTestNode(t, keyPath, nil, "")
	if id2 := n2.Host.ID(); id2 != id1 {
		t.Fatalf("peer id changed across restart: %s != %s", id2, id1)
	}
}

func TestCorruptedIdentityRejected(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{IdentityKeyPath: keyPath}); err == nil {
		t.Fatal("expected error for corrupted key file")
	}
}

func TestConnectAndPing(t *testing.T) {
	dir := t.TempDir()
	srv := newTestNode(t, filepath.Join(dir, "srv.key"), []string{testListen}, "")
	cli := newTestNode(t, filepath.Join(dir, "cli.key"), nil, "")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := cli.Host.Connect(ctx, peer.AddrInfo{ID: srv.Host.ID(), Addrs: srv.Host.Addrs()}); err != nil {
		t.Fatalf("connect: %v", err)
	}
	res := <-cli.Ping.Ping(ctx, srv.Host.ID())
	if res.Error != nil {
		t.Fatalf("ping: %v", res.Error)
	}
	if res.RTT <= 0 {
		t.Fatalf("rtt = %v, want > 0", res.RTT)
	}
}

func TestDialAndPing(t *testing.T) {
	dir := t.TempDir()
	srv := newTestNode(t, filepath.Join(dir, "srv.key"), []string{testListen}, "")
	cli := newTestNode(t, filepath.Join(dir, "cli.key"), nil, "")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	target := srv.Host.Addrs()[0].String() + "/p2p/" + srv.Host.ID().String()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := cli.DialAndPing(ctx, log, []string{target}); err != nil {
		t.Fatalf("dial and ping: %v", err)
	}
}

func TestPrivateNetwork(t *testing.T) {
	dir := t.TempDir()
	pskA := writePSK(t, filepath.Join(dir, "a.key"))
	pskB := writePSK(t, filepath.Join(dir, "b.key"))

	srv := newTestNode(t, filepath.Join(dir, "srv.key"), []string{testTCPListen}, pskA)
	cliOK := newTestNode(t, filepath.Join(dir, "cli1.key"), nil, pskA)
	cliBad := newTestNode(t, filepath.Join(dir, "cli2.key"), nil, pskB)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ai := peer.AddrInfo{ID: srv.Host.ID(), Addrs: srv.Host.Addrs()}
	if err := cliOK.Host.Connect(ctx, ai); err != nil {
		t.Fatalf("same psk connect: %v", err)
	}

	bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer bcancel()
	if err := cliBad.Host.Connect(bctx, ai); err == nil {
		t.Fatal("expected connect with wrong psk to fail")
	}
}

func TestRelayTransportOption(t *testing.T) {
	for _, tc := range []struct {
		name   string
		enable bool
		want   bool
	}{
		{name: "disabled by default without listeners", enable: false, want: false},
		{name: "explicitly enabled", enable: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, err := New(Options{
				IdentityKeyPath:      filepath.Join(t.TempDir(), "node.key"),
				Logger:               testSlog(),
				EnableRelayTransport: tc.enable,
			})
			if err != nil {
				t.Fatalf("create node: %v", err)
			}
			defer n.Close()
			sw, ok := n.Host.Network().(*swarm.Swarm)
			if !ok {
				t.Fatalf("host network is %T, want *swarm.Swarm", n.Host.Network())
			}
			id := n.Host.ID()
			addr := ma.StringCast(fmt.Sprintf(
				"/ip4/127.0.0.1/udp/4001/quic-v1/p2p/%s/p2p-circuit/p2p/%s", id, id))
			if got := sw.TransportForDialing(addr) != nil; got != tc.want {
				t.Fatalf("relay transport available = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPrivateNetworkVersusQUIC(t *testing.T) {
	dir := t.TempDir()
	psk := writePSK(t, filepath.Join(dir, "a.key"))
	_, err := New(Options{
		IdentityKeyPath:   filepath.Join(dir, "node.key"),
		ListenAddrs:       []string{testListen},
		PrivateNetworkKey: psk,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err == nil {
		t.Fatal("expected error for QUIC listen addr in private network mode")
	}
}

func TestLoadPSK(t *testing.T) {
	dir := t.TempDir()

	if psk, err := LoadPSK(""); err != nil || psk != nil {
		t.Fatalf("empty path: psk=%v err=%v", psk, err)
	}

	badHex := filepath.Join(dir, "badhex.key")
	if err := os.WriteFile(badHex, []byte("zz"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPSK(badHex); err == nil {
		t.Fatal("expected error for non-hex psk")
	}

	short := filepath.Join(dir, "short.key")
	if err := os.WriteFile(short, []byte(hex.EncodeToString(make([]byte, 16))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPSK(short); err == nil {
		t.Fatal("expected error for short psk")
	}

	if _, err := LoadPSK(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("expected error for missing psk file")
	}
}

func writePSK(t *testing.T, path string) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
