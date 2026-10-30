package p2p

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/pnet"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/shared/version"
)

type Options struct {
	IdentityKeyPath string
	// IdentityKey is the in-memory libp2p private key (injected when the PC
	// engine unlocks). When set it takes precedence over IdentityKeyPath and
	// nothing is read from or written to disk.
	IdentityKey       crypto.PrivKey
	ListenAddrs       []string
	PrivateNetworkKey string
	Logger            *slog.Logger

	// EnableHolePunching enables the DCUtR hole-punching service (attempts to
	// upgrade a relayed connection to a direct one).
	EnableHolePunching bool
	// EnableRelayTransport enables relay transport for clients without listen
	// addresses to dial via /p2p-circuit. libp2p disables relay by default with
	// NoListenAddrs, so such nodes must enable it explicitly.
	EnableRelayTransport bool
	// HolePunchHook is optional: it receives DCUtR events (for metrics export).
	HolePunchHook func(*holepunch.Event)
	// ConnectionGater performs admission checks when a connection is
	// established (for example, allowing inbound connections only via relay).
	ConnectionGater connmgr.ConnectionGater
}

type Node struct {
	Host host.Host
	Ping *ping.PingService
	priv crypto.PrivKey
}

func New(opts Options) (*Node, error) {
	priv := opts.IdentityKey
	if priv == nil {
		if opts.IdentityKeyPath == "" {
			return nil, fmt.Errorf("p2p: identity key or identity key path is required")
		}
		var err error
		priv, err = LoadOrCreateIdentity(opts.IdentityKeyPath)
		if err != nil {
			return nil, err
		}
	}
	psk, err := LoadPSK(opts.PrivateNetworkKey)
	if err != nil {
		return nil, err
	}
	if psk != nil {
		for _, s := range opts.ListenAddrs {
			addr, err := ma.NewMultiaddr(s)
			if err != nil {
				return nil, fmt.Errorf("parse listen multiaddr %q: %w", s, err)
			}
			if usesQUICStack(addr) {
				return nil, fmt.Errorf("listen %q: QUIC isn't available in private network mode (libp2p limitation); use /tcp or ws", s)
			}
		}
		opts.Logger.Warn("private network enabled: QUIC unavailable (libp2p), transports degraded to TCP/WS")
	}

	libp2pOpts := []libp2p.Option{
		libp2p.Identity(priv),
		libp2p.UserAgent("teleporter/" + version.Version),
	}
	if len(opts.ListenAddrs) > 0 {
		libp2pOpts = append(libp2pOpts, libp2p.ListenAddrStrings(opts.ListenAddrs...))
	} else {
		libp2pOpts = append(libp2pOpts, libp2p.NoListenAddrs)
	}
	if psk != nil {
		libp2pOpts = append(libp2pOpts, libp2p.PrivateNetwork(psk))
	}
	if opts.ConnectionGater != nil {
		libp2pOpts = append(libp2pOpts, libp2p.ConnectionGater(opts.ConnectionGater))
	}
	if opts.EnableRelayTransport {
		libp2pOpts = append(libp2pOpts, libp2p.EnableRelay())
	}
	if opts.EnableHolePunching {
		libp2pOpts = append(libp2pOpts,
			libp2p.EnableHolePunching(holepunch.WithTracer(&slogTracer{log: opts.Logger, hook: opts.HolePunchHook})))
	}

	h, err := libp2p.New(libp2pOpts...)
	if err != nil {
		return nil, fmt.Errorf("create libp2p host: %w", err)
	}
	return &Node{Host: h, Ping: ping.NewPingService(h), priv: priv}, nil
}

// PrivateKey returns the node identity key for in-process signing.
func (n *Node) PrivateKey() crypto.PrivKey {
	if n == nil {
		return nil
	}
	return n.priv
}

func (n *Node) Close() error {
	return n.Host.Close()
}

func (n *Node) AddrStrings() []string {
	return AddrStrings(n.Host.Addrs())
}

func AddrStrings(addrs []ma.Multiaddr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

// ParseAddrs parses a list of multiaddrs in string form.
func ParseAddrs(ss []string) ([]ma.Multiaddr, error) {
	out := make([]ma.Multiaddr, 0, len(ss))
	for _, s := range ss {
		a, err := ma.NewMultiaddr(s)
		if err != nil {
			return nil, fmt.Errorf("parse multiaddr %q: %w", s, err)
		}
		out = append(out, a)
	}
	return out, nil
}

func usesQUICStack(addr ma.Multiaddr) bool {
	for _, p := range []int{ma.P_QUIC, ma.P_QUIC_V1, ma.P_WEBTRANSPORT, ma.P_WEBRTC_DIRECT} {
		if _, err := addr.ValueForProtocol(p); err == nil {
			return true
		}
	}
	return false
}

func LoadPSK(path string) (pnet.PSK, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private network key %s: %w", path, err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("parse private network key %s (expect hex): %w", path, err)
	}
	if len(key) < 32 {
		return nil, fmt.Errorf("private network key %s: need at least 32 bytes, got %d", path, len(key))
	}
	return pnet.PSK(key), nil
}

// DialAndPing connects to each target multiaddr (must carry /p2p/<peer-id>),
// pings the peer and logs the RTT plus the addresses observed via identify.
func (n *Node) DialAndPing(ctx context.Context, log *slog.Logger, targets []string) error {
	for _, target := range targets {
		maAddr, err := ma.NewMultiaddr(target)
		if err != nil {
			return fmt.Errorf("parse multiaddr %q: %w", target, err)
		}
		ai, err := peer.AddrInfoFromP2pAddr(maAddr)
		if err != nil {
			return fmt.Errorf("multiaddr %q: %w", target, err)
		}

		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = n.Host.Connect(dctx, *ai)
		cancel()
		if err != nil {
			return fmt.Errorf("connect %s: %w", ai.ID, err)
		}

		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res := <-n.Ping.Ping(pctx, ai.ID)
		cancel()
		if res.Error != nil {
			return fmt.Errorf("ping %s: %w", ai.ID, res.Error)
		}

		log.Info("ping ok",
			"peer", ai.ID.String(),
			"rtt", res.RTT.String(),
			"observed_addrs", AddrStrings(n.Host.Peerstore().Addrs(ai.ID)),
		)
	}
	return nil
}
