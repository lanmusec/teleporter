// Package transport creates the PC-side libp2p host and provides relay-only connections and stream opening.
package transport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/lanmusec/teleporter/shared/p2p"
)

const dialTimeout = 10 * time.Second

type Client struct {
	node *p2p.Node
}

func New(priv crypto.PrivKey, log *slog.Logger) (*Client, error) {
	return NewWithGater(priv, nil, log)
}

// NewWithGater creates the client host with a relay-only connection gater.
// Hole punching is intentionally disabled for overlay v1.
func NewWithGater(priv crypto.PrivKey, gater connmgr.ConnectionGater, log *slog.Logger) (*Client, error) {
	if priv == nil {
		return nil, errors.New("transport: device key is required")
	}
	node, err := p2p.New(p2p.Options{
		IdentityKey:          priv,
		Logger:               log,
		EnableRelayTransport: true,
		ConnectionGater:      gater,
	})
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	return &Client{node: node}, nil
}

func (c *Client) Host() host.Host { return c.node.Host }
func (c *Client) PeerID() peer.ID { return c.node.Host.ID() }
func (c *Client) Close() error    { return c.node.Close() }

// Connect dials the target peer; addrs may be direct addresses or /p2p-circuit relay addresses.
func (c *Client) Connect(ctx context.Context, id peer.ID, addrs []string) error {
	if id == "" {
		return errors.New("transport: missing peer id")
	}
	if c.node.Host.Network().Connectedness(id) == network.Connected {
		return nil
	}
	mas, err := p2p.ParseAddrs(addrs)
	if err != nil {
		return err
	}
	if len(mas) == 0 {
		return fmt.Errorf("transport: no addrs for %s", id)
	}
	cctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if err := c.node.Host.Connect(cctx, peer.AddrInfo{ID: id, Addrs: mas}); err != nil {
		return fmt.Errorf("transport: connect %s: %w", id, err)
	}
	return nil
}

// Ping measures the RTT to the target peer with libp2p ping. The caller must establish the connection first.
func (c *Client) Ping(ctx context.Context, id peer.ID, timeout time.Duration) (time.Duration, error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := <-c.node.Ping.Ping(pctx, id)
	if res.Error != nil {
		return 0, res.Error
	}
	return res.RTT, nil
}

// OpenStream opens a control/overlay data-protocol stream; the caller owns
// timeouts and closing. Relay data-plane connections are marked limited by
// libp2p, where streams are denied by default and must be explicitly allowed.
func (c *Client) OpenStream(ctx context.Context, id peer.ID, protocolID string) (network.Stream, error) {
	sctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	sctx = network.WithAllowLimitedConn(sctx, "tporter.overlay")
	stream, err := c.node.Host.NewStream(sctx, id, libp2pprotocol.ID(protocolID))
	if err != nil {
		return nil, fmt.Errorf("transport: open %s to %s: %w", protocolID, id, err)
	}
	return stream, nil
}
