package overlayapi

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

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

// ServerOptions wires the overlay control stream.
type ServerOptions struct {
	Host                host.Host
	Controller          *Controller
	AuthenticateClient  ClientAuthFunc
	AuthenticateGateway GatewayAuthFunc
	// GatewaySeen is an optional liveness callback invoked after a successful
	// gateway register/sync. It keeps the registry Node from expiring.
	GatewaySeen func(ctx context.Context, peerID peer.ID) error
	Logger      *slog.Logger
	Timeout     time.Duration
}

// Server speaks /teleporter/overlay/1.0.0: one request/response per stream.
type Server struct {
	host        host.Host
	controller  *Controller
	authClient  ClientAuthFunc
	authGW      GatewayAuthFunc
	gatewaySeen func(ctx context.Context, peerID peer.ID) error
	log         *slog.Logger
	timeout     time.Duration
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
	return &Server{
		host:        opts.Host,
		controller:  opts.Controller,
		authClient:  opts.AuthenticateClient,
		authGW:      opts.AuthenticateGateway,
		gatewaySeen: opts.GatewaySeen,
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

	resp := s.dispatch(ctx, stream.Conn().RemotePeer(), &req)
	if err := protocol.WriteMsg(stream, resp); err != nil {
		s.log.Debug("overlay response write failed", "peer", stream.Conn().RemotePeer(), "err", err)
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
		resp, cErr := s.controller.GatewaySync(remote, kind.GatewaySync)
		if cErr != nil {
			return errorFailure(cErr)
		}
		s.touchGateway(ctx, remote)
		return &protocol.OverlayResponse{Kind: &protocol.OverlayResponse_GatewaySync{GatewaySync: resp}}

	default:
		return errorFailure(newError(protocol.OverlayError_CODE_INVALID_REQUEST, "unsupported overlay request"))
	}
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
