package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/njarr/overlink/internal/acl"
	"github.com/njarr/overlink/internal/protocol"
	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/vnet"
)

type Options struct {
	Host  host.Host
	Store store.Store
	Pool  *vnet.Pool
	TTL   time.Duration

	// SweepEvery 是租约清扫周期，<=0 时取 TTL/3（最小 1s）。
	SweepEvery time.Duration

	// Metrics 非 nil 时注册 RPC 指标（方法计数与耗时）。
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
	pool       *vnet.Pool
	ttl        time.Duration
	sweepEvery time.Duration
	log        *slog.Logger
	metrics    *rpcMetrics
}

func New(opts Options) (*Server, error) {
	if opts.Host == nil || opts.Store == nil || opts.Pool == nil || opts.Log == nil {
		return nil, errors.New("server: host, store, pool and logger are required")
	}
	if opts.TTL <= 0 {
		return nil, errors.New("server: ttl must be positive")
	}
	every := opts.SweepEvery
	if every <= 0 {
		every = max(opts.TTL/3, time.Second)
	}
	s := &Server{
		host:       opts.Host,
		store:      opts.Store,
		pool:       opts.Pool,
		ttl:        opts.TTL,
		sweepEvery: every,
		log:        opts.Log,
	}
	if opts.Metrics != nil {
		s.metrics = &rpcMetrics{
			requests: prometheus.NewCounterVec(prometheus.CounterOpts{
				Name: "olreg_rpc_requests_total", Help: "Registry RPC requests by method and result."},
				[]string{"method", "result"}),
			duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
				Name:    "olreg_rpc_duration_seconds",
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

// Run 运行租约清扫循环，阻塞到 ctx 结束。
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
	case *protocol.Request_Renew:
		return "renew"
	case *protocol.Request_LookupPeer:
		return "lookup_peer"
	case *protocol.Request_RegisterRelay:
		return "register_relay"
	case *protocol.Request_ListRelays:
		return "list_relays"
	case *protocol.Request_Sync:
		return "sync"
	default:
		return "unknown"
	}
}

func (s *Server) dispatch(ctx context.Context, remote peer.ID, req *protocol.Request) *protocol.Response {
	switch k := req.Kind.(type) {
	case *protocol.Request_Register:
		return s.handleRegister(ctx, remote, k.Register)
	case *protocol.Request_Renew:
		return s.handleRenew(ctx, remote, k.Renew)
	case *protocol.Request_LookupPeer:
		return s.handleLookup(ctx, remote, k.LookupPeer)
	case *protocol.Request_RegisterRelay:
		return s.handleRegisterRelay(ctx, remote, k.RegisterRelay)
	case *protocol.Request_ListRelays:
		return s.handleListRelays(ctx, remote, k.ListRelays)
	case *protocol.Request_Sync:
		return s.handleSync(ctx, remote, k.Sync)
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
	if len(req.ReachableSubnets) == 0 {
		return errResp("bad_request", "reachable_subnets is required")
	}
	if len(req.Addrs) == 0 {
		return errResp("bad_request", "addrs is required")
	}
	for _, a := range req.Addrs {
		if _, err := ma.NewMultiaddr(a); err != nil {
			return errResp("bad_request", fmt.Sprintf("invalid addr %q: %v", a, err))
		}
	}

	subnets := make([]*net.IPNet, 0, len(req.ReachableSubnets))
	seen := make(map[string]bool, len(req.ReachableSubnets))
	for _, sstr := range req.ReachableSubnets {
		if seen[sstr] {
			return errResp("bad_request", fmt.Sprintf("duplicate reachable_subnet %q", sstr))
		}
		seen[sstr] = true
		n, err := vnet.ParseSubnet(sstr)
		if err != nil {
			return errResp("bad_request", err.Error())
		}
		subnets = append(subnets, n)
	}

	network := req.Network
	if network == "" {
		network = "default"
	}
	if _, err := s.store.GetNetwork(ctx, network); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errResp("network_not_found", fmt.Sprintf("network %q does not exist", network))
		}
		s.log.Error("load network", "network", network, "err", err)
		return errResp("internal", "store failure")
	}
	if err := s.checkSubnetOverlap(ctx, network, remote.String(), subnets); err != nil {
		return errResp("subnet_overlap", err.Error())
	}

	existing, err := s.store.GetNode(ctx, remote.String())
	hasExisting := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("load node", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}

	used, err := s.allocatedVnets(ctx)
	if err != nil {
		s.log.Error("list allocated vnets", "err", err)
		return errResp("internal", "store failure")
	}

	assignments := make([]store.Vnet, 0, len(subnets))
	for i, sub := range subnets {
		realSubnet := req.ReachableSubnets[i]
		if hasExisting {
			if v, ok := findVnet(existing.Vnets, realSubnet); ok {
				assignments = append(assignments, v)
				continue
			}
		}
		vn, err := s.pool.Allocate(sub, used)
		if err != nil {
			return errResp("vnet_allocation_failed", err.Error())
		}
		used = append(used, vn)
		assignments = append(assignments, store.Vnet{
			RealSubnet: realSubnet,
			Cidr:       vn.String(),
			GatewayVIP: vnet.GatewayVIP(vn).String(),
		})
	}

	rec := store.Node{
		PeerID:           remote.String(),
		Network:          network,
		Addrs:            req.Addrs,
		RelayAddrs:       req.RelayAddrs,
		ReachableSubnets: req.ReachableSubnets,
		Vnets:            assignments,
		Version:          req.Version,
		LastSeen:         time.Now(),
	}
	rev, err := s.store.PutNode(ctx, rec)
	if err != nil {
		s.log.Error("put node", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}

	routes, err := s.store.Routes(ctx)
	if err != nil {
		s.log.Error("list routes", "err", err)
		return errResp("internal", "store failure")
	}
	aclRules, err := s.store.ListACL(ctx)
	if err != nil {
		s.log.Error("list acl", "err", err)
		return errResp("internal", "store failure")
	}

	resp := &protocol.RegisterResp{Revision: rev, Network: network}
	for _, v := range assignments {
		resp.Vnets = append(resp.Vnets, &protocol.VnetAssignment{
			RealSubnet: v.RealSubnet,
			VnetCidr:   v.Cidr,
			GatewayVip: v.GatewayVIP,
		})
	}
	for _, r := range routes {
		if r.Network != network {
			continue
		}
		resp.Routes = append(resp.Routes, &protocol.Route{
			VnetCidr: r.VnetCIDR,
			Subnet:   r.Subnet,
			PeerId:   peerIDBytes(r.PeerID),
		})
	}
	for _, r := range aclRules {
		if r.Network != network {
			continue
		}
		resp.Acl = append(resp.Acl, aclToProto(r))
	}

	s.log.Info("node registered",
		"peer", remote.String(),
		"network", network,
		"subnets", req.ReachableSubnets,
		"vnets", vnetStrings(assignments),
		"revision", rev,
	)
	return &protocol.Response{Kind: &protocol.Response_Register{Register: resp}}
}

func (s *Server) handleRenew(ctx context.Context, remote peer.ID, req *protocol.RenewReq) *protocol.Response {
	if peer.ID(req.PeerId) != remote {
		return errResp("peer_mismatch", "peer_id must match the connection identity")
	}
	if err := s.store.TouchNode(ctx, remote.String(), time.Now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errResp("not_registered", "renew received before registration")
		}
		s.log.Error("touch node", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}
	rev, err := s.store.Revision(ctx)
	if err != nil {
		s.log.Error("read revision", "err", err)
		return errResp("internal", "store failure")
	}
	s.log.Debug("node renewed", "peer", remote.String(), "revision", rev)
	return &protocol.Response{Kind: &protocol.Response_Renew{Renew: &protocol.RenewResp{Revision: rev}}}
}

func (s *Server) handleLookup(ctx context.Context, remote peer.ID, req *protocol.LookupPeerReq) *protocol.Response {
	requester, err := s.store.GetNode(ctx, remote.String())
	if errors.Is(err, store.ErrNotFound) {
		return errResp("not_registered", "lookup before registration")
	}
	if err != nil {
		s.log.Error("load requester", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}

	target := peer.ID(req.PeerId)
	node, err := s.store.GetNode(ctx, target.String())
	if errors.Is(err, store.ErrNotFound) || (err == nil && node.Network != requester.Network) {
		// 跨组网不可见：与"不存在"同一响应，避免探测出其它组网的成员
		return errResp("not_found", "peer not registered")
	}
	if err != nil {
		s.log.Error("lookup node", "target", target.String(), "err", err)
		return errResp("internal", "store failure")
	}

	resp := &protocol.LookupPeerResp{
		PeerId:           peerIDBytes(node.PeerID),
		Addrs:            node.Addrs,
		RelayAddrs:       node.RelayAddrs,
		ReachableSubnets: node.ReachableSubnets,
	}
	for _, v := range node.Vnets {
		resp.Vnets = append(resp.Vnets, &protocol.VnetAssignment{
			RealSubnet: v.RealSubnet,
			VnetCidr:   v.Cidr,
			GatewayVip: v.GatewayVIP,
		})
	}
	s.log.Debug("peer looked up", "from", remote.String(), "target", target.String())
	return &protocol.Response{Kind: &protocol.Response_LookupPeer{LookupPeer: resp}}
}

func (s *Server) handleRegisterRelay(ctx context.Context, remote peer.ID, req *protocol.RegisterRelayReq) *protocol.Response {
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

	rec := store.Relay{
		PeerID:          remote.String(),
		Addrs:           req.Addrs,
		Region:          req.Region,
		MaxReservations: req.MaxReservations,
		LastSeen:        time.Now(),
	}
	if err := s.store.PutRelay(ctx, rec); err != nil {
		s.log.Error("put relay", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}
	s.log.Info("relay registered",
		"peer", remote.String(),
		"region", req.Region,
		"max_reservations", req.MaxReservations,
		"addrs", len(req.Addrs),
	)

	rev, err := s.store.Revision(ctx)
	if err != nil {
		s.log.Error("read revision", "err", err)
		return errResp("internal", "store failure")
	}
	return &protocol.Response{Kind: &protocol.Response_RegisterRelay{
		RegisterRelay: &protocol.RegisterRelayResp{Revision: rev},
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

// handleSync 返回最新路由与 ACL 全量快照（MVP：revision 变化即全量，
// 接口形态已为增量预留 since_revision）。
func (s *Server) handleSync(ctx context.Context, remote peer.ID, _ *protocol.SyncReq) *protocol.Response {
	requester, err := s.store.GetNode(ctx, remote.String())
	if errors.Is(err, store.ErrNotFound) {
		return errResp("not_registered", "sync before registration")
	}
	if err != nil {
		s.log.Error("load requester", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}
	network := requester.Network

	routes, err := s.store.Routes(ctx)
	if err != nil {
		s.log.Error("list routes", "err", err)
		return errResp("internal", "store failure")
	}
	aclRules, err := s.store.ListACL(ctx)
	if err != nil {
		s.log.Error("list acl", "err", err)
		return errResp("internal", "store failure")
	}
	rev, err := s.store.Revision(ctx)
	if err != nil {
		s.log.Error("read revision", "err", err)
		return errResp("internal", "store failure")
	}
	resp := &protocol.SyncResp{Revision: rev, Network: network}
	routeCount := 0
	for _, r := range routes {
		if r.Network != network {
			continue
		}
		routeCount++
		resp.Routes = append(resp.Routes, &protocol.Route{
			VnetCidr: r.VnetCIDR,
			Subnet:   r.Subnet,
			PeerId:   peerIDBytes(r.PeerID),
		})
	}
	aclCount := 0
	for _, r := range aclRules {
		if r.Network != network {
			continue
		}
		aclCount++
		resp.Acl = append(resp.Acl, aclToProto(r))
	}
	s.log.Debug("sync served", "from", remote.String(), "network", network, "revision", rev, "routes", routeCount, "acl", aclCount)
	return &protocol.Response{Kind: &protocol.Response_Sync{Sync: resp}}
}

func aclToProto(r acl.Rule) *protocol.AclRule {
	return &protocol.AclRule{
		Id:         r.ID,
		SourceVnet: r.SourceVNet,
		DestVnet:   r.DestVNet,
		Protocol:   r.Protocol,
		Ports:      r.Ports,
	}
}

func aclFromProto(r *protocol.AclRule) acl.Rule {
	return acl.Rule{
		ID:         r.Id,
		SourceVNet: r.SourceVnet,
		DestVNet:   r.DestVnet,
		Protocol:   r.Protocol,
		Ports:      r.Ports,
	}
}

// peerIDBytes 把存储层的 PeerID 字符串（base58 文本）转成线上原始字节。
func peerIDBytes(s string) []byte {
	pid, err := peer.Decode(s)
	if err != nil {
		return nil
	}
	return []byte(pid)
}

// checkSubnetOverlap 校验同组网内真实网段不与其它网关注册的网段重叠；
// 跨组网允许重叠——这正是虚拟段寻址要解决的场景。
func (s *Server) checkSubnetOverlap(ctx context.Context, network, self string, subnets []*net.IPNet) error {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	for _, n := range nodes {
		if n.PeerID == self || n.Network != network {
			continue
		}
		for _, sstr := range n.ReachableSubnets {
			other, err := vnet.ParseSubnet(sstr)
			if err != nil {
				continue
			}
			for _, sub := range subnets {
				if vnet.Overlaps(sub, other) {
					return fmt.Errorf("subnet %s overlaps %s of peer %s in network %q", sub, sstr, n.PeerID, network)
				}
			}
		}
	}
	return nil
}

func (s *Server) allocatedVnets(ctx context.Context) ([]*net.IPNet, error) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	var out []*net.IPNet
	for _, n := range nodes {
		for _, v := range n.Vnets {
			vn, err := vnet.ParseSubnet(v.Cidr)
			if err != nil {
				return nil, fmt.Errorf("stored vnet %q: %w", v.Cidr, err)
			}
			out = append(out, vn)
		}
	}
	return out, nil
}

func findVnet(vnets []store.Vnet, realSubnet string) (store.Vnet, bool) {
	for _, v := range vnets {
		if v.RealSubnet == realSubnet {
			return v, true
		}
	}
	return store.Vnet{}, false
}

func vnetStrings(vnets []store.Vnet) []string {
	out := make([]string, 0, len(vnets))
	for _, v := range vnets {
		out = append(out, v.RealSubnet+" -> "+v.Cidr)
	}
	return out
}
