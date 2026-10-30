package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/p2p"
)

type Options struct {
	Host  host.Host
	Store store.Store
	TTL   time.Duration

	// SweepEvery is the lease sweep period; <=0 uses TTL/3 (minimum 1s).
	SweepEvery time.Duration

	// When Metrics is non-nil, RPC metrics (method counts and durations) are registered.
	Metrics prometheus.Registerer

	Log *slog.Logger
}

type rpcMetrics struct {
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

type Server struct {
	host       host.Host
	store      store.Store
	ttl        time.Duration
	sweepEvery time.Duration
	log        *slog.Logger
	metrics    *rpcMetrics
}

func New(opts Options) (*Server, error) {
	if opts.Host == nil || opts.Store == nil || opts.Log == nil {
		return nil, errors.New("server: host, store and logger are required")
	}
	if opts.TTL <= 0 {
		return nil, errors.New("server: ttl must be positive")
	}
	if _, err := opts.Host.ID().ExtractPublicKey(); err != nil {
		return nil, fmt.Errorf("server: center identity must embed its public key: %w", err)
	}
	every := opts.SweepEvery
	if every <= 0 {
		every = max(opts.TTL/3, time.Second)
	}
	s := &Server{
		host:       opts.Host,
		store:      opts.Store,
		ttl:        opts.TTL,
		sweepEvery: every,
		log:        opts.Log,
	}
	if opts.Metrics != nil {
		s.metrics = &rpcMetrics{
			requests: prometheus.NewCounterVec(prometheus.CounterOpts{
				Name: "tcenter_rpc_requests_total", Help: "Registry RPC requests by method and result."},
				[]string{"method", "result"}),
			duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
				Name:    "tcenter_rpc_duration_seconds",
				Help:    "Registry RPC duration by method.",
				Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1},
			}, []string{"method"}),
		}
		opts.Metrics.MustRegister(s.metrics.requests, s.metrics.duration)
	}
	return s, nil
}

func (s *Server) Start() {
	s.host.SetStreamHandler(libp2pprotocol.ID(protocol.ID), s.handleStream)
}

// Run runs the lease sweep loop and blocks until ctx ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(s.sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sweep(ctx)
		}
	}
}

func (s *Server) sweep(ctx context.Context) {
	expired, err := s.store.ExpireNodes(ctx, time.Now().Add(-s.ttl))
	if err != nil {
		s.log.Error("lease sweep failed", "err", err)
		return
	}
	if len(expired) > 0 {
		s.log.Info("nodes expired", "count", len(expired), "peers", expired)
	}

	expiredRelays, err := s.store.ExpireRelays(ctx, time.Now().Add(-s.ttl))
	if err != nil {
		s.log.Error("relay sweep failed", "err", err)
		return
	}
	if len(expiredRelays) > 0 {
		s.log.Info("relays expired", "count", len(expiredRelays), "peers", expiredRelays)
	}
}

func (s *Server) handleStream(stream network.Stream) {
	defer stream.Close()
	remote := stream.Conn().RemotePeer()

	var req protocol.Request
	if err := protocol.ReadMsg(stream, &req); err != nil {
		s.log.Warn("read registry request", "peer", remote.String(), "err", err)
		stream.Reset()
		return
	}

	method := requestMethod(&req)
	start := time.Now()
	resp := s.dispatch(context.Background(), remote, &req)
	if s.metrics != nil {
		result := "ok"
		if resp.GetError() != nil {
			result = "error"
		}
		s.metrics.requests.WithLabelValues(method, result).Inc()
		s.metrics.duration.WithLabelValues(method).Observe(time.Since(start).Seconds())
	}

	if err := protocol.WriteMsg(stream, resp); err != nil {
		s.log.Warn("write registry response", "peer", remote.String(), "err", err)
		stream.Reset()
	}
}

func requestMethod(req *protocol.Request) string {
	switch req.Kind.(type) {
	case *protocol.Request_Register:
		return "register"
	case *protocol.Request_RegisterRelay:
		return "register_relay"
	case *protocol.Request_ListRelays:
		return "list_relays"
	default:
		return "unknown"
	}
}

func (s *Server) dispatch(ctx context.Context, remote peer.ID, req *protocol.Request) *protocol.Response {
	switch k := req.Kind.(type) {
	case *protocol.Request_Register:
		return s.handleRegister(ctx, remote, k.Register)
	case *protocol.Request_RegisterRelay:
		return s.handleRegisterRelay(ctx, remote, k.RegisterRelay)
	case *protocol.Request_ListRelays:
		return s.handleListRelays(ctx, remote, k.ListRelays)
	default:
		return errResp("bad_request", "unknown request kind")
	}
}

func errResp(code, msg string) *protocol.Response {
	return &protocol.Response{
		Kind: &protocol.Response_Error{Error: &protocol.RpcError{Code: code, Message: msg}},
	}
}

func (s *Server) handleRegister(ctx context.Context, remote peer.ID, req *protocol.RegisterReq) *protocol.Response {
	if peer.ID(req.PeerId) != remote {
		return errResp("peer_mismatch", "peer_id must match the connection identity")
	}
	if len(req.Addrs) == 0 {
		return errResp("bad_request", "addrs is required")
	}
	for _, a := range req.Addrs {
		if _, err := ma.NewMultiaddr(a); err != nil {
			return errResp("bad_request", fmt.Sprintf("invalid addr %q: %v", a, err))
		}
	}
	networkUID, enrErr := s.resolveEnrollment(ctx, remote, req.EnrollToken)
	if enrErr != nil {
		return enrErr
	}
	network, err := s.store.GetNetworkByUID(ctx, networkUID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errResp("network_not_found", fmt.Sprintf("network %d does not exist", networkUID))
		}
		s.log.Error("load network", "network_uid", networkUID, "err", err)
		return errResp("internal", "store failure")
	}
	rev, err := s.store.PutNode(ctx, store.Node{
		PeerID:     remote.String(),
		NetworkUID: networkUID,
		Addrs:      req.Addrs,
		RelayAddrs: req.RelayAddrs,
		Version:    req.Version,
		LastSeen:   time.Now(),
	})
	if err != nil {
		s.log.Error("put node", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}
	s.log.Info("node registered",
		"peer", remote.String(),
		"network", network.ID,
		"network_uid", networkUID,
		"revision", rev,
	)
	return &protocol.Response{Kind: &protocol.Response_Register{Register: &protocol.RegisterResp{
		Revision:   rev,
		Network:    network.ID,
		NetworkUid: networkUID,
	}}}
}

// resolveEnrollment decides the registering node's ownership (self-reports are
// not trusted): first enrollment requires a one-time gateway invite (validated,
// atomically redeemed, and bound to known_peers); afterwards re-registration is
// always invite-free via known_peers. Neither present → reject (never silently
// bypass admission). Returns the network's internal identifier (network_uid).
func (s *Server) resolveEnrollment(ctx context.Context, remote peer.ID, token string) (uint64, *protocol.Response) {
	known, err := s.store.GetKnownPeer(ctx, remote.String())
	if err == nil {
		if token != "" {
			// An enrolled node re-registering with a token: not consumed again (supports deployments that keep the token in configuration)
			s.log.Debug("gateway invite ignored: peer already enrolled",
				"peer", remote.String(), "network_uid", known.NetworkUID)
		}
		return known.NetworkUID, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.log.Error("load known peer", "peer", remote.String(), "err", err)
		return 0, errResp("internal", "store failure")
	}
	if token == "" {
		return 0, errResp("not_enrolled", "peer is not enrolled; generate a gateway invite in the target network")
	}

	sum := sha256.Sum256([]byte(token))
	redemption, err := s.store.RedeemGatewayInvite(ctx, sum[:], remote.String(), time.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return 0, errResp("token_invalid", "gateway invite is invalid or revoked")
	case errors.Is(err, store.ErrGatewayInviteExpired):
		return 0, errResp("token_expired", "gateway invite has expired")
	case errors.Is(err, store.ErrPeerEnrolledElsewhere):
		s.log.Warn("gateway invite not consumed: peer bound to another network",
			"peer", remote.String())
		return 0, errResp("token_invalid", "peer is already enrolled in another network")
	case errors.Is(err, store.ErrNameConflict):
		s.log.Warn("gateway invite not consumed: display name conflict",
			"peer", remote.String())
		return 0, errResp("token_invalid", "gateway display name is already in use; rename the invite")
	case err != nil:
		s.log.Error("redeem gateway invite", "peer", remote.String(), "err", err)
		return 0, errResp("internal", "store failure")
	}
	invite := redemption.Invite
	if !redemption.AlreadyEnrolled {
		s.auditGatewayInviteRedeem(ctx, invite, remote.String())
	}
	s.log.Info("peer enrolled",
		"peer", remote.String(),
		"network_uid", invite.NetworkUID,
		"invite_id", invite.ID,
	)
	return invite.NetworkUID, nil
}

// auditGatewayInviteRedeem audits the redemption event on a best-effort basis; failures do not roll back a completed enrollment binding.
func (s *Server) auditGatewayInviteRedeem(ctx context.Context, invite store.GatewayInvite, peerID string) {
	detail := map[string]any{
		"network_uid": invite.NetworkUID,
		"invite_id":   invite.ID,
		"peer_id":     peerID,
	}
	if net, err := s.store.GetNetworkByUID(ctx, invite.NetworkUID); err == nil {
		detail["network"] = net.ID
	}
	ev := store.AuditEvent{
		At:     time.Now().UTC(),
		Actor:  "system",
		Roles:  []string{},
		Method: "REGISTER",
		Action: "gateway_invite.redeem",
		Target: "gateway_invite:" + invite.ID,
		Detail: detail,
	}
	if err := s.store.AppendAudit(ctx, ev); err != nil {
		s.log.Error("append gateway invite audit", "invite_id", invite.ID, "peer", peerID, "err", err)
	}
}

func relayConfigToProto(rc store.RelayConfig) *protocol.NodeConfig {
	return &protocol.NodeConfig{
		Region:             rc.Region,
		MaxReservations:    rc.MaxReservations,
		CircuitDurationSec: rc.CircuitDurationSec,
		CircuitDataBytes:   rc.CircuitDataBytes,
	}
}

// peerIDBytes converts the store's PeerID string (base58 text) into the raw wire bytes.
func peerIDBytes(s string) []byte {
	pid, err := peer.Decode(s)
	if err != nil {
		return nil
	}
	return []byte(pid)
}

func (s *Server) handleRegisterRelay(ctx context.Context, remote peer.ID, req *protocol.RegisterRelayReq) *protocol.Response {
	if peer.ID(req.PeerId) != remote {
		return errResp("peer_mismatch", "peer_id must match the connection identity")
	}
	if len(req.Addrs) == 0 {
		return errResp("bad_request", "addrs is required")
	}
	advertisable := make([]string, 0, len(req.Addrs))
	for _, a := range req.Addrs {
		addr, err := ma.NewMultiaddr(a)
		if err != nil {
			return errResp("bad_request", fmt.Sprintf("invalid addr %q: %v", a, err))
		}
		if !p2p.IsAdvertisableAddr(addr) {
			continue
		}
		advertisable = append(advertisable, a)
	}
	if len(advertisable) == 0 {
		return errResp("bad_request", "addrs: at least one non-loopback address is required")
	}

	// Region and quota are filled in from the center configuration (registration is now only address reporting)
	rc, err := s.store.GetRelayConfig(ctx)
	if err != nil {
		s.log.Error("load relay config", "err", err)
		return errResp("internal", "store failure")
	}
	rec := store.Relay{
		PeerID:          remote.String(),
		Addrs:           advertisable,
		Region:          rc.Region,
		MaxReservations: rc.MaxReservations,
		LastSeen:        time.Now(),
	}
	if err := s.store.PutRelay(ctx, rec); err != nil {
		s.log.Error("put relay", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}
	s.log.Info("relay registered",
		"peer", remote.String(),
		"region", rc.Region,
		"max_reservations", rc.MaxReservations,
		"addrs", len(advertisable),
	)

	rev, err := s.store.Revision(ctx)
	if err != nil {
		s.log.Error("read revision", "err", err)
		return errResp("internal", "store failure")
	}
	return &protocol.Response{Kind: &protocol.Response_RegisterRelay{
		RegisterRelay: &protocol.RegisterRelayResp{Revision: rev, Config: relayConfigToProto(rc)},
	}}
}

func (s *Server) handleListRelays(ctx context.Context, remote peer.ID, _ *protocol.ListRelaysReq) *protocol.Response {
	relays, err := s.store.ListRelays(ctx)
	if err != nil {
		s.log.Error("list relays", "err", err)
		return errResp("internal", "store failure")
	}
	resp := &protocol.ListRelaysResp{}
	for _, r := range relays {
		resp.Relays = append(resp.Relays, &protocol.Relay{
			PeerId:          peerIDBytes(r.PeerID),
			Addrs:           r.Addrs,
			Region:          r.Region,
			MaxReservations: r.MaxReservations,
		})
	}
	s.log.Debug("relays listed", "from", remote.String(), "count", len(relays))
	return &protocol.Response{Kind: &protocol.Response_ListRelays{ListRelays: resp}}
}
