// Package overlayclient speaks the center overlay control protocol
// (/teleporter/overlay/1.0.0) for gateways and clients.
package overlayclient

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

	proto "github.com/lanmusec/teleporter/proto"
)

// Options configures a center overlay client. Endpoints are full multiaddrs
// including /p2p/<center-peer-id>; multiple addresses for the same center are
// tried in order.
type Options struct {
	Host      host.Host
	Endpoints []string
	Timeout   time.Duration
	Logger    *slog.Logger
}

// Client is safe for concurrent use. It remembers the last successful
// endpoint and starts failover from there.
type Client struct {
	host      host.Host
	endpoints []peer.AddrInfo
	timeout   time.Duration
	log       *slog.Logger

	mu        sync.Mutex
	preferred int
}

// ProtocolError is an application-level error returned by tcenter.
type ProtocolError struct {
	Code    proto.OverlayError_Code
	Message string
}

func (e *ProtocolError) Error() string {
	return fmt.Sprintf("overlay center error %s: %s", e.Code, e.Message)
}

// New parses endpoint multiaddrs. All endpoints must be non-empty and include
// a peer ID.
func New(opts Options) (*Client, error) {
	if opts.Host == nil {
		return nil, errors.New("overlayclient: host is required")
	}
	if len(opts.Endpoints) == 0 {
		return nil, errors.New("overlayclient: at least one center endpoint is required")
	}
	eps := make([]peer.AddrInfo, 0, len(opts.Endpoints))
	for _, raw := range opts.Endpoints {
		if raw == "" {
			return nil, errors.New("overlayclient: empty endpoint")
		}
		ai, err := peer.AddrInfoFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("overlayclient: endpoint %q: %w", raw, err)
		}
		if ai.ID == "" || len(ai.Addrs) == 0 {
			return nil, fmt.Errorf("overlayclient: endpoint %q must include peer id and address", raw)
		}
		eps = append(eps, *ai)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Client{host: opts.Host, endpoints: eps, timeout: timeout, log: logger}, nil
}

// CenterPeer returns the peer ID configured for the center. The v1 control
// plane is single-instance, so all endpoints are expected to resolve to the
// same peer.
func (c *Client) CenterPeer() peer.ID {
	return c.endpoints[0].ID
}

// Call sends one request and decodes the response. Protocol errors are
// returned as *ProtocolError; transport/connection failures are retried
// against the remaining endpoints.
func (c *Client) Call(ctx context.Context, req *proto.OverlayRequest) (*proto.OverlayResponse, error) {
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
			if centerErr := resp.GetError(); centerErr != nil {
				return nil, &ProtocolError{Code: centerErr.GetCode(), Message: centerErr.GetMessage()}
			}
			return resp, nil
		}
		var protoErr *ProtocolError
		if errors.As(err, &protoErr) {
			return nil, err
		}
		lastErr = fmt.Errorf("endpoint %s: %w", c.endpoints[idx].ID, err)
		c.log.Warn("overlay center endpoint failed", "endpoint", c.endpoints[idx].ID.String(), "err", err)
	}
	return nil, lastErr
}

func (c *Client) callOne(ctx context.Context, ep peer.AddrInfo, req *proto.OverlayRequest) (*proto.OverlayResponse, error) {
	if c.host.Network().Connectedness(ep.ID) != network.Connected {
		connectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := c.host.Connect(connectCtx, ep)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("connect: %w", err)
		}
	}

	streamCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	stream, err := c.host.NewStream(streamCtx, ep.ID, proto.OverlayID)
	if err != nil {
		return nil, fmt.Errorf("open overlay stream: %w", err)
	}
	defer stream.Close()
	deadline := time.Now().Add(c.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = stream.SetDeadline(deadline)

	if err := proto.WriteMsg(stream, req); err != nil {
		stream.Reset()
		return nil, fmt.Errorf("write overlay request: %w", err)
	}
	var resp proto.OverlayResponse
	if err := proto.ReadMsg(stream, &resp); err != nil {
		stream.Reset()
		return nil, fmt.Errorf("read overlay response: %w", err)
	}
	return &resp, nil
}

func (c *Client) GatewayRegister(ctx context.Context, req *proto.OverlayGatewayRegisterRequest) (*proto.OverlayGatewayRegisterResponse, error) {
	resp, err := c.Call(ctx, &proto.OverlayRequest{Kind: &proto.OverlayRequest_GatewayRegister{GatewayRegister: req}})
	if err != nil {
		return nil, err
	}
	out := resp.GetGatewayRegister()
	if out == nil {
		return nil, errors.New("overlayclient: unexpected gateway_register response")
	}
	return out, nil
}

func (c *Client) GatewaySync(ctx context.Context, req *proto.OverlayGatewaySyncRequest) (*proto.OverlayGatewaySyncResponse, error) {
	resp, err := c.Call(ctx, &proto.OverlayRequest{Kind: &proto.OverlayRequest_GatewaySync{GatewaySync: req}})
	if err != nil {
		return nil, err
	}
	out := resp.GetGatewaySync()
	if out == nil {
		return nil, errors.New("overlayclient: unexpected gateway_sync response")
	}
	return out, nil
}

func (c *Client) Join(ctx context.Context, req *proto.OverlayJoinRequest) (*proto.OverlayJoinResponse, error) {
	resp, err := c.Call(ctx, &proto.OverlayRequest{Kind: &proto.OverlayRequest_Join{Join: req}})
	if err != nil {
		return nil, err
	}
	out := resp.GetJoin()
	if out == nil {
		return nil, errors.New("overlayclient: unexpected join response")
	}
	return out, nil
}

func (c *Client) Sync(ctx context.Context, req *proto.OverlaySyncRequest) (*proto.OverlaySyncResponse, error) {
	resp, err := c.Call(ctx, &proto.OverlayRequest{Kind: &proto.OverlayRequest_Sync{Sync: req}})
	if err != nil {
		return nil, err
	}
	out := resp.GetSync()
	if out == nil {
		return nil, errors.New("overlayclient: unexpected sync response")
	}
	return out, nil
}

func (c *Client) Heartbeat(ctx context.Context, req *proto.OverlayHeartbeatRequest) (*proto.OverlayHeartbeatResponse, error) {
	resp, err := c.Call(ctx, &proto.OverlayRequest{Kind: &proto.OverlayRequest_Heartbeat{Heartbeat: req}})
	if err != nil {
		return nil, err
	}
	out := resp.GetHeartbeat()
	if out == nil {
		return nil, errors.New("overlayclient: unexpected heartbeat response")
	}
	return out, nil
}

func (c *Client) ReportAudit(ctx context.Context, req *proto.OverlayAuditRequest) (*proto.OverlayAuditResponse, error) {
	resp, err := c.Call(ctx, &proto.OverlayRequest{Kind: &proto.OverlayRequest_ReportAudit{ReportAudit: req}})
	if err != nil {
		return nil, err
	}
	out := resp.GetReportAudit()
	if out == nil {
		return nil, errors.New("overlayclient: unexpected report_audit response")
	}
	return out, nil
}
