package overlayapi

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"

	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
)

// ClientAuthFunc authenticates a client overlay request. Implementations
// verify the DeviceAuth credential/signature for the given action, check
// device status/revocation, and return the identity used for authorization.
type ClientAuthFunc func(ctx context.Context, remote peer.ID, auth *protocol.DeviceAuth, action devicecred.Action) (Identity, error)

// GatewayAuthFunc authenticates a gateway registration. The registry normally
// binds the peer to a Node/enrollment; the callback owns that policy.
type GatewayAuthFunc func(ctx context.Context, remote peer.ID, req *protocol.OverlayGatewayRegisterRequest) error

// DisplayName is one center-managed, display-only relay name.
type DisplayName struct {
	PeerID string
	Name   string
}

// ClientDisplayNames is optional cosmetic name data attached to client
// snapshots. It never participates in authorization or routing.
type ClientDisplayNames struct {
	Gateways map[string]string // peer ID -> gateway name
	Relays   []DisplayName
}

// ServerOptions wires the overlay control stream.
type ServerOptions struct {
	Host                host.Host
	Controller          *Controller
	AuthenticateClient  ClientAuthFunc
	AuthenticateGateway GatewayAuthFunc
	// ClientNames supplies optional center-managed relay/gateway names for
	// client join/sync responses. Errors are logged and names are omitted.
	ClientNames func(ctx context.Context) (ClientDisplayNames, error)
	// GatewaySeen is an optional liveness callback invoked after a successful
	// gateway register/sync. It keeps the registry Node from expiring.
	GatewaySeen func(ctx context.Context, peerID peer.ID) error
	// Metrics optionally registers overlay RPC counters and durations. The
	// gateway_sync duration includes its long-poll wait.
	Metrics prometheus.Registerer
	Logger  *slog.Logger
	Timeout time.Duration
}

// Server speaks /teleporter/overlay/1.0.0: one request/response per stream.
type Server struct {
	host        host.Host
	controller  *Controller
	authClient  ClientAuthFunc
	authGW      GatewayAuthFunc
	clientNames func(ctx context.Context) (ClientDisplayNames, error)
	gatewaySeen func(ctx context.Context, peerID peer.ID) error
	metrics     *overlayRPCMetrics
	log         *slog.Logger
	timeout     time.Duration
}

type overlayRPCMetrics struct {
	requests    *prometheus.CounterVec
	duration    *prometheus.HistogramVec
	gatewaySync *prometheus.HistogramVec
}

func newOverlayRPCMetrics(reg prometheus.Registerer) *overlayRPCMetrics {
	m := &overlayRPCMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tcenter_overlay_rpc_requests_total",
			Help: "Overlay control RPC requests by method and result.",
		}, []string{"method", "result"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "tcenter_overlay_rpc_duration_seconds",
			Help: "Overlay control RPC duration by method; gateway_sync includes its long-poll wait.",
			Buckets: []float64{
				0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 10, 15,
			},
		}, []string{"method"}),
		gatewaySync: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "tcenter_overlay_gateway_sync_duration_seconds",
			Help: "Gateway sync authorization and snapshot construction time, excluding the long-poll wait.",
			Buckets: []float64{
				0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1,
			},
		}, []string{"result"}),
	}
	reg.MustRegister(m.requests, m.duration, m.gatewaySync)
	for _, method := range []string{
		"join", "sync", "heartbeat", "report_audit", "gateway_register", "gateway_sync", "unknown",
	} {
		m.requests.WithLabelValues(method, "ok").Add(0)
		m.requests.WithLabelValues(method, "error").Add(0)
	}
	m.gatewaySync.WithLabelValues("ok")
	m.gatewaySync.WithLabelValues("error")
	return m
}

func (m *overlayRPCMetrics) observeGatewaySync(d time.Duration, ok bool) {
	if m == nil {
		return
	}
	result := "error"
	if ok {
		result = "ok"
	}
	m.gatewaySync.WithLabelValues(result).Observe(d.Seconds())
}

func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Host == nil {
		return nil, errors.New("overlayapi: host is required")
	}
	if opts.Controller == nil {
		return nil, errors.New("overlayapi: controller is required")
	}
	if opts.AuthenticateClient == nil {
		return nil, errors.New("overlayapi: client authenticator is required")
	}
	if opts.AuthenticateGateway == nil {
		return nil, errors.New("overlayapi: gateway authenticator is required")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	var metrics *overlayRPCMetrics
	if opts.Metrics != nil {
		metrics = newOverlayRPCMetrics(opts.Metrics)
	}
	return &Server{
		host:        opts.Host,
		controller:  opts.Controller,
		authClient:  opts.AuthenticateClient,
		authGW:      opts.AuthenticateGateway,
		clientNames: opts.ClientNames,
		gatewaySeen: opts.GatewaySeen,
		metrics:     metrics,
		log:         logger,
		timeout:     timeout,
	}, nil
}

// Start registers the overlay stream handler.
func (s *Server) Start() {
	s.host.SetStreamHandler(protocol.OverlayID, s.handleStream)
}

// Close unregisters the overlay stream handler.
func (s *Server) Close() {
	s.host.RemoveStreamHandler(protocol.OverlayID)
}

func (s *Server) handleStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(s.timeout))

	var req protocol.OverlayRequest
	if err := protocol.ReadMsg(stream, &req); err != nil {
		s.log.Debug("overlay request read failed", "peer", stream.Conn().RemotePeer(), "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	start := time.Now()
	resp := s.dispatch(ctx, stream.Conn().RemotePeer(), &req)
	if s.metrics != nil {
		result := "ok"
		if resp.GetError() != nil {
			result = "error"
		}
		method := overlayRequestMethod(&req)
		s.metrics.requests.WithLabelValues(method, result).Inc()
		s.metrics.duration.WithLabelValues(method).Observe(time.Since(start).Seconds())
	}
	if err := protocol.WriteMsg(stream, resp); err != nil {
		s.log.Debug("overlay response write failed", "peer", stream.Conn().RemotePeer(), "err", err)
	}
}

func overlayRequestMethod(req *protocol.OverlayRequest) string {
	switch req.GetKind().(type) {
	case *protocol.OverlayRequest_Join:
		return "join"
	case *protocol.OverlayRequest_Sync:
		return "sync"
	case *protocol.OverlayRequest_Heartbeat:
		return "heartbeat"
	case *protocol.OverlayRequest_ReportAudit:
		return "report_audit"
	case *protocol.OverlayRequest_GatewayRegister:
		return "gateway_register"
	case *protocol.OverlayRequest_GatewaySync:
		return "gateway_sync"
	default:
		return "unknown"
	}
}

func (s *Server) dispatch(ctx context.Context, remote peer.ID, req *protocol.OverlayRequest) *protocol.OverlayResponse {
	switch kind := req.GetKind().(type) {
	case *protocol.OverlayRequest_Join:
		identity, err := s.authClient(ctx, remote, kind.Join.GetAuth(), devicecred.ActionOverlayJoin)
		if err != nil {
			return authFailure(err)
		}
		resp, cErr := s.controller.Join(identity, kind.Join)
		if cErr != nil {
			return errorFailure(cErr)
		}
		s.enrichJoinNames(ctx, resp)
		return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_Join{Join: resp}}

	case *protocol.OverlayRequest_Sync:
		identity, err := s.authClient(ctx, remote, kind.Sync.GetAuth(), devicecred.ActionOverlaySync)
		if err != nil {
			return authFailure(err)
		}
		resp, cErr := s.controller.Sync(identity, kind.Sync)
		if cErr != nil {
			return errorFailure(cErr)
		}
		s.enrichSyncNames(ctx, resp)
		return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_Sync{Sync: resp}}

	case *protocol.OverlayRequest_Heartbeat:
		identity, err := s.authClient(ctx, remote, kind.Heartbeat.GetAuth(), devicecred.ActionOverlayHeartbeat)
		if err != nil {
			return authFailure(err)
		}
		resp, cErr := s.controller.Heartbeat(identity, kind.Heartbeat)
		if cErr != nil {
			return errorFailure(cErr)
		}
		return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_Heartbeat{Heartbeat: resp}}

	case *protocol.OverlayRequest_ReportAudit:
		identity, err := s.authClient(ctx, remote, kind.ReportAudit.GetAuth(), devicecred.ActionOverlayAudit)
		if err != nil {
			return authFailure(err)
		}
		resp, cErr := s.controller.Audit(identity, kind.ReportAudit)
		if cErr != nil {
			return errorFailure(cErr)
		}
		return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_ReportAudit{ReportAudit: resp}}

	case *protocol.OverlayRequest_GatewayRegister:
		if err := s.authGW(ctx, remote, kind.GatewayRegister); err != nil {
			return authFailure(err)
		}
		resp, cErr := s.controller.RegisterGateway(remote, kind.GatewayRegister)
		if cErr != nil {
			return errorFailure(cErr)
		}
		s.log.Info("overlay gateway registered",
			"peer", remote.String(),
			"network", kind.GatewayRegister.GetNetworkUid(),
			"relay_addrs", len(kind.GatewayRegister.GetRelayAddrs()),
			"real_prefixes", kind.GatewayRegister.GetRealPrefixes())
		s.touchGateway(ctx, remote)
		return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_GatewayRegister{GatewayRegister: resp}}

	case *protocol.OverlayRequest_GatewaySync:
		// Sync is authorized by the gateway registration bound to this network
		// and remote peer (RegisterGateway required the Node/enrollment auth).
		// wait_sec turns polling into a change-aware long poll: the response is
		// sent as soon as the overlay revision changes (or the wait expires).
		if wait := kind.GatewaySync.GetWaitSec(); wait > 0 {
			waitDur := time.Duration(wait) * time.Second
			if maxWait := s.timeout - 2*time.Second; maxWait > 0 && waitDur > maxWait {
				waitDur = maxWait
			}
			waitCtx, cancel := context.WithTimeout(ctx, waitDur)
			s.controller.WaitForRevision(waitCtx, kind.GatewaySync.GetSinceRevision())
			cancel()
		}
		syncStart := time.Now()
		resp, cErr := s.controller.GatewaySync(remote, kind.GatewaySync)
		s.metrics.observeGatewaySync(time.Since(syncStart), cErr == nil)
		if cErr != nil {
			return errorFailure(cErr)
		}
		s.touchGateway(ctx, remote)
		return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_GatewaySync{GatewaySync: resp}}

	default:
		return errorFailure(newError(protocol.OverlayError_CODE_INVALID_REQUEST, "unsupported overlay request"))
	}
}

func (s *Server) enrichJoinNames(ctx context.Context, resp *protocol.OverlayJoinResponse) {
	if resp == nil {
		return
	}
	names := s.loadClientDisplayNames(ctx)
	applyGatewayDisplayNames(resp.GetGateways(), names.Gateways)
	for _, route := range resp.GetRoutes() {
		applyGatewayDisplayNames(route.GetCandidates(), names.Gateways)
	}
	resp.Relays = relayDisplayNames(names.Relays)
}

func (s *Server) enrichSyncNames(ctx context.Context, resp *protocol.OverlaySyncResponse) {
	if resp == nil {
		return
	}
	names := s.loadClientDisplayNames(ctx)
	applyGatewayDisplayNames(resp.GetGateways(), names.Gateways)
	for _, route := range resp.GetRoutes() {
		applyGatewayDisplayNames(route.GetCandidates(), names.Gateways)
	}
	resp.Relays = relayDisplayNames(names.Relays)
}

func (s *Server) loadClientDisplayNames(ctx context.Context) ClientDisplayNames {
	if s.clientNames == nil {
		return ClientDisplayNames{}
	}
	names, err := s.clientNames(ctx)
	if err != nil {
		s.log.Warn("overlay client display names", "err", err)
		return ClientDisplayNames{}
	}
	return names
}

func applyGatewayDisplayNames(endpoints []*protocol.OverlayGatewayEndpoint, names map[string]string) {
	for _, ep := range endpoints {
		if ep == nil || len(ep.GetPeerId()) == 0 {
			continue
		}
		if name := names[peer.ID(ep.GetPeerId()).String()]; name != "" {
			ep.DisplayName = name
		}
	}
}

func relayDisplayNames(names []DisplayName) []*protocol.OverlayRelay {
	if len(names) == 0 {
		return nil
	}
	sorted := append([]DisplayName(nil), names...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].PeerID < sorted[j].PeerID })
	out := make([]*protocol.OverlayRelay, 0, len(sorted))
	seen := make(map[string]struct{}, len(sorted))
	for _, item := range sorted {
		if item.PeerID == "" || item.Name == "" {
			continue
		}
		id, err := peer.Decode(item.PeerID)
		if err != nil {
			continue
		}
		if _, ok := seen[id.String()]; ok {
			continue
		}
		seen[id.String()] = struct{}{}
		out = append(out, &protocol.OverlayRelay{
			PeerId:      []byte(id),
			DisplayName: item.Name,
		})
	}
	return out
}

func (s *Server) touchGateway(ctx context.Context, remote peer.ID) {
	if s.gatewaySeen == nil {
		return
	}
	if err := s.gatewaySeen(ctx, remote); err != nil {
		s.log.Warn("overlay gateway keepalive failed", "peer", remote.String(), "err", err)
	}
}

func errorFailure(err *Error) *protocol.OverlayResponse {
	return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_Error{Error: &protocol.OverlayError{
		Code:    err.Code,
		Message: err.Message,
	}}}
}

func authFailure(err error) *protocol.OverlayResponse {
	var overlayErr *Error
	if errors.As(err, &overlayErr) {
		return errorFailure(overlayErr)
	}
	code := protocol.OverlayError_CODE_UNAUTHENTICATED
	if errors.Is(err, devicecred.ErrExpired) {
		code = protocol.OverlayError_CODE_CREDENTIAL_EXPIRED
	}
	return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_Error{Error: &protocol.OverlayError{
		Code:    code,
		Message: err.Error(),
	}}}
}
