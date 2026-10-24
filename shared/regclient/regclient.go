package regclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/p2p"
)

// Params configures generic gateway node enrollment. The center resolves the
// network from the enroll token (first enrollment) or known_peers (restart).
type Params struct {
	EnrollToken string
	RelayAddrs  []string
	Version     string
}

// RegistryError is an application-level error returned by tcenter.
type RegistryError struct {
	Code    string
	Message string
}

func (e *RegistryError) Error() string {
	return fmt.Sprintf("registry error %s: %s", e.Code, e.Message)
}

type Client struct {
	host      host.Host
	endpoints []peer.AddrInfo
	log       *slog.Logger

	mu        sync.Mutex
	preferred int
}

// New creates a registry client. Callers own their registration cadence.
func New(h host.Host, endpoints []string, log *slog.Logger) (*Client, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("regclient: at least one endpoint is required")
	}
	eps := make([]peer.AddrInfo, 0, len(endpoints))
	for _, s := range endpoints {
		maAddr, err := ma.NewMultiaddr(s)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", s, err)
		}
		ai, err := peer.AddrInfoFromP2pAddr(maAddr)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: %w", s, err)
		}
		eps = append(eps, *ai)
	}
	return &Client{host: h, endpoints: eps, log: log}, nil
}

// Call tries endpoints in order, starting with the last successful one.
func (c *Client) Call(ctx context.Context, req *protocol.Request) (*protocol.Response, error) {
	c.mu.Lock()
	start := c.preferred
	c.mu.Unlock()
	var lastErr error
	for i := 0; i < len(c.endpoints); i++ {
		idx := (start + i) % len(c.endpoints)
		resp, err := c.callOne(ctx, c.endpoints[idx], req)
		if err == nil {
			c.mu.Lock()
			c.preferred = idx
			c.mu.Unlock()
			return resp, nil
		}
		var regErr *RegistryError
		if errors.As(err, &regErr) {
			return nil, err
		}
		lastErr = fmt.Errorf("endpoint %s: %w", c.endpoints[idx].ID, err)
		c.log.Warn("registry endpoint failed", "endpoint", c.endpoints[idx].ID.String(), "err", err)
	}
	return nil, lastErr
}

func (c *Client) callOne(ctx context.Context, ep peer.AddrInfo, req *protocol.Request) (*protocol.Response, error) {
	if c.host.Network().Connectedness(ep.ID) != network.Connected {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := c.host.Connect(cctx, ep)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("connect: %w", err)
		}
	}

	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stream, err := c.host.NewStream(sctx, ep.ID, libp2pprotocol.ID(protocol.ID))
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	if err := protocol.WriteMsg(stream, req); err != nil {
		stream.Reset()
		return nil, err
	}
	var resp protocol.Response
	if err := protocol.ReadMsg(stream, &resp); err != nil {
		stream.Reset()
		return nil, err
	}
	if e := resp.GetError(); e != nil {
		return nil, &RegistryError{Code: e.Code, Message: e.Message}
	}
	return &resp, nil
}

// Register enrolls/refreshes a generic gateway node record.
func (c *Client) Register(ctx context.Context, p Params) (*protocol.RegisterResp, error) {
	req := &protocol.Request{
		Kind: &protocol.Request_Register{Register: &protocol.RegisterReq{
			PeerId:      []byte(c.host.ID()),
			Addrs:       p2p.AddrStrings(c.host.Addrs()),
			RelayAddrs:  append([]string(nil), p.RelayAddrs...),
			Version:     p.Version,
			EnrollToken: p.EnrollToken,
		}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return nil, err
	}
	r := resp.GetRegister()
	if r == nil {
		return nil, errors.New("unexpected response type for register")
	}
	c.log.Info("registered with tcenter",
		"network", r.GetNetwork(),
		"network_uid", r.GetNetworkUid(),
		"relay_addrs", len(p.RelayAddrs),
		"revision", r.GetRevision(),
	)
	return r, nil
}

// RegisterRelay reports relay reachability; relay quotas come from tcenter.
func (c *Client) RegisterRelay(ctx context.Context, addrs []string) (*protocol.NodeConfig, error) {
	if len(addrs) == 0 {
		return nil, errors.New("regclient: relay addrs is required")
	}
	req := &protocol.Request{
		Kind: &protocol.Request_RegisterRelay{RegisterRelay: &protocol.RegisterRelayReq{
			PeerId: []byte(c.host.ID()),
			Addrs:  append([]string(nil), addrs...),
		}},
	}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return nil, err
	}
	r := resp.GetRegisterRelay()
	if r == nil {
		return nil, errors.New("unexpected response type for register_relay")
	}
	return r.GetConfig(), nil
}

func (c *Client) ListRelays(ctx context.Context) ([]*protocol.Relay, error) {
	req := &protocol.Request{Kind: &protocol.Request_ListRelays{ListRelays: &protocol.ListRelaysReq{}}}
	resp, err := c.Call(ctx, req)
	if err != nil {
		return nil, err
	}
	r := resp.GetListRelays()
	if r == nil {
		return nil, errors.New("unexpected response type for list_relays")
	}
	return r.GetRelays(), nil
}
