package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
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
	TTL   time.Duration

	// VnetSpace 是每网络独立使用的虚拟地址命名空间（配置 vnet_space）。
	VnetSpace *vnet.Pool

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
	ttl        time.Duration
	sweepEvery time.Duration
	vnetSpace  *vnet.Pool
	log        *slog.Logger
	metrics    *rpcMetrics
}

func New(opts Options) (*Server, error) {
	if opts.Host == nil || opts.Store == nil || opts.Log == nil {
		return nil, errors.New("server: host, store and logger are required")
	}
	if opts.VnetSpace == nil {
		return nil, errors.New("server: vnet space is required")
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
		ttl:        opts.TTL,
		sweepEvery: every,
		vnetSpace:  opts.VnetSpace,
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

	declared := req.ReachableSubnets
	declaredNets, err := parseSubnets(declared)
	if err != nil {
		return errResp("bad_request", err.Error())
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
	if resp := s.suspendedResponse(ctx, network.TeamID); resp != nil {
		return resp
	}

	existing, err := s.store.GetNode(ctx, remote.String())
	hasExisting := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("load node", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}

	// 网段以中心为准，三级权威：节点覆盖 > 中心既有记录 > 首次声明值。
	subnets, authoritative := declaredNets, declared
	override, _, ovErr := s.store.GetNodeConfig(ctx, remote.String())
	hasOverride := ovErr == nil
	if ovErr != nil && !errors.Is(ovErr, store.ErrNotFound) {
		s.log.Error("load node config", "peer", remote.String(), "err", ovErr)
		return errResp("internal", "store failure")
	}
	if hasOverride && len(override.ReachableSubnets) > 0 {
		authoritative = override.ReachableSubnets
		subnets, err = parseSubnets(authoritative)
		if err != nil {
			s.log.Error("node config reachable_subnets invalid", "peer", remote.String(), "err", err)
			return errResp("internal", "store failure")
		}
		if !equalStrings(declared, authoritative) {
			s.log.Info("reachable_subnets overridden by node config",
				"peer", remote.String(), "declared", declared, "center", authoritative)
		}
	} else if hasExisting {
		if !equalStrings(declared, existing.ReachableSubnets) {
			s.log.Warn("reachable_subnets drift: keeping center value",
				"peer", remote.String(), "declared", declared, "center", existing.ReachableSubnets)
		}
		authoritative = existing.ReachableSubnets
		subnets, err = parseSubnets(authoritative)
		if err != nil {
			s.log.Error("stored reachable_subnets invalid", "peer", remote.String(), "err", err)
			return errResp("internal", "store failure")
		}
	}
	if err := s.checkSubnetOverlap(ctx, networkUID, remote.String(), subnets); err != nil {
		return errResp("subnet_overlap", err.Error())
	}

	// 节点虚拟段从每网络独立的 vnet_space 中按同掩码分配；
	// 只与"本网络"已用虚拟段比较（不同网络可复用相同虚拟段）。
	used, err := s.allocatedVnets(ctx, networkUID)
	if err != nil {
		s.log.Error("list allocated vnets", "network_uid", networkUID, "err", err)
		return errResp("internal", "store failure")
	}

	assignments := make([]store.Vnet, 0, len(subnets))
	for i, sub := range subnets {
		realSubnet := authoritative[i]
		if hasExisting {
			if v, ok := findVnet(existing.Vnets, realSubnet); ok {
				assignments = append(assignments, v)
				continue
			}
		}
		vn, err := s.vnetSpace.Allocate(sub, used)
		if err != nil {
			return errResp("vnet_allocation_failed", fmt.Sprintf("%v（vnet_space %s）", err, s.vnetSpace.CIDR()))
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
		NetworkUID:       networkUID,
		Addrs:            req.Addrs,
		RelayAddrs:       req.RelayAddrs,
		ReachableSubnets: authoritative,
		Vnets:            assignments,
		Version:          req.Version,
		LastSeen:         time.Now(),
	}
	if hasExisting {
		// 保留节点上报的应用状态（续约时维护，重注册不重置）
		rec.AppliedConfigRevision = existing.AppliedConfigRevision
		rec.RestartPending = existing.RestartPending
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

	resp := &protocol.RegisterResp{Revision: rev, Network: network.ID}
	for _, v := range assignments {
		resp.Vnets = append(resp.Vnets, &protocol.VnetAssignment{
			RealSubnet: v.RealSubnet,
			VnetCidr:   v.Cidr,
			GatewayVip: v.GatewayVIP,
		})
	}
	for _, r := range routes {
		if r.NetworkUID != networkUID {
			continue
		}
		resp.Routes = append(resp.Routes, &protocol.Route{
			VnetCidr: r.VnetCIDR,
			Subnet:   r.Subnet,
			PeerId:   peerIDBytes(r.PeerID),
		})
	}
	for _, r := range aclRules {
		if r.NetworkUID != networkUID {
			continue
		}
		resp.Acl = append(resp.Acl, aclToProto(r))
	}

	cfgP, err := s.effectiveNodeConfig(ctx, rec)
	if err != nil {
		s.log.Error("build effective config", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}
	resp.Config = cfgP

	s.log.Info("node registered",
		"peer", remote.String(),
		"network", network.ID,
		"network_uid", networkUID,
		"subnets", authoritative,
		"vnets", vnetStrings(assignments),
		"config_revision", cfgP.ConfigRevision,
		"revision", rev,
	)
	return &protocol.Response{Kind: &protocol.Response_Register{Register: resp}}
}

// effectiveNodeConfig 合成节点生效配置：网络默认配置 ⊕ 节点覆盖（完整下发）。
// 网段三级权威：节点覆盖 > 节点记录 > 空。config_revision = 网络默认 revision
// + 节点覆盖 revision（任一变更即递增，供"是否落后"指示与热更判定；
// 注：两层配置变更同时会递增全局 revision，走既有 Sync 通道即时下发）。
func (s *Server) effectiveNodeConfig(ctx context.Context, node store.Node) (*protocol.NodeConfig, error) {
	net, err := s.store.GetNetworkByUID(ctx, node.NetworkUID)
	if err != nil {
		return nil, fmt.Errorf("load network %d: %w", node.NetworkUID, err)
	}
	ov, ovRev, err := s.store.GetNodeConfig(ctx, node.PeerID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("load node config %s: %w", node.PeerID, err)
	}
	merged := store.MergeNodeConfig(net.DefaultConfig, ov, node.ReachableSubnets)
	return nodeConfigToProto(merged, net.ID, net.ConfigRevision+ovRev), nil
}

func nodeConfigToProto(c store.NodeConfig, network string, revision uint64) *protocol.NodeConfig {
	return &protocol.NodeConfig{
		ConfigRevision:     revision,
		Network:            network,
		ReachableSubnets:   c.ReachableSubnets,
		RenewIntervalSec:   c.RenewIntervalSec,
		TunMtu:             c.TunMTU,
		MssClamp:           c.MSSClamp,
		DatapathEnabled:    c.DatapathEnabled,
		Region:             c.Region,
		MaxReservations:    c.MaxReservations,
		CircuitDurationSec: c.CircuitDurationSec,
		CircuitDataBytes:   c.CircuitDataBytes,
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

// resolveEnrollment 决定注册节点归属（不信任自报）：首次入网凭 enroll token
// （校验并原子扣减、绑定 known_peers）；此后一律凭 known_peers 免 token 重注册。
// 两者皆无 → 拒绝（不静默绕过准入）。返回网络内部标识（network_uid）。
func (s *Server) resolveEnrollment(ctx context.Context, remote peer.ID, token string) (uint64, *protocol.Response) {
	known, err := s.store.GetKnownPeer(ctx, remote.String())
	if err == nil {
		if token != "" {
			// 已入网节点携 token 重注册：不重复消耗（支持配置中保留 token 的部署）
			s.log.Debug("enroll token ignored: peer already enrolled",
				"peer", remote.String(), "network_uid", known.NetworkUID)
		}
		// known-peer 路径同样先校验团队停用：停用期间不得注册（不产生消费/绑定）。
		if resp := s.networkSuspendedResponse(ctx, known.NetworkUID); resp != nil {
			return 0, resp
		}
		return known.NetworkUID, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		s.log.Error("load known peer", "peer", remote.String(), "err", err)
		return 0, errResp("internal", "store failure")
	}
	if token == "" {
		return 0, errResp("not_enrolled", "peer is not enrolled; provide an enroll token issued via the admin API")
	}

	sum := sha256.Sum256([]byte(token))
	// 消费前做非消费性查找：团队已停用时直接拒绝，保证 token 配额与
	// known_peers 绑定均不受影响。
	pre, err := s.store.GetTokenByHash(ctx, sum[:])
	switch {
	case err == nil:
		if resp := s.networkSuspendedResponse(ctx, pre.NetworkUID); resp != nil {
			return 0, resp
		}
	case !errors.Is(err, store.ErrNotFound):
		s.log.Error("lookup token", "peer", remote.String(), "err", err)
		return 0, errResp("internal", "store failure")
	}
	consumed, err := s.store.ConsumeToken(ctx, sum[:], remote.String(), time.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		return 0, errResp("token_invalid", "enroll token is invalid or revoked")
	case errors.Is(err, store.ErrTokenExpired):
		return 0, errResp("token_expired", "enroll token has expired")
	case errors.Is(err, store.ErrTokenExhausted):
		return 0, errResp("token_exhausted", "enroll token has no uses left")
	case err != nil:
		s.log.Error("consume token", "peer", remote.String(), "err", err)
		return 0, errResp("internal", "store failure")
	}
	// 消费与停用检查之间的竞态兜底：已停用则不绑定 known_peers。
	if resp := s.networkSuspendedResponse(ctx, consumed.NetworkUID); resp != nil {
		return 0, resp
	}
	if err := s.store.PutKnownPeer(ctx, store.KnownPeer{
		PeerID:          remote.String(),
		NetworkUID:      consumed.NetworkUID,
		FirstEnrolledAt: time.Now(),
	}); err != nil {
		s.log.Error("bind known peer", "peer", remote.String(), "err", err)
		return 0, errResp("internal", "store failure")
	}
	s.log.Info("peer enrolled",
		"peer", remote.String(),
		"network_uid", consumed.NetworkUID,
		"token", consumed.ID,
		"uses_left", consumed.UsesLeft,
	)
	return consumed.NetworkUID, nil
}

// parseSubnets 解析并去重校验网段列表。
func parseSubnets(list []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, sstr := range list {
		if seen[sstr] {
			return nil, fmt.Errorf("duplicate reachable_subnet %q", sstr)
		}
		seen[sstr] = true
		n, err := vnet.ParseSubnet(sstr)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// equalStrings 无序比较（声明漂移判定不关心声明顺序）。
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	sort.Strings(as)
	sort.Strings(bs)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

// networkSuspendedResponse 按网络定位所属团队并检查停用；网络不存在时返回
// network_not_found（与注册主流程一致）。
func (s *Server) networkSuspendedResponse(ctx context.Context, networkUID uint64) *protocol.Response {
	network, err := s.store.GetNetworkByUID(ctx, networkUID)
	if errors.Is(err, store.ErrNotFound) {
		return errResp("network_not_found", fmt.Sprintf("network %d does not exist", networkUID))
	}
	if err != nil {
		s.log.Error("load network for suspension check", "network_uid", networkUID, "err", err)
		return errResp("internal", "store failure")
	}
	return s.suspendedResponse(ctx, network.TeamID)
}

// suspendedResponse 检查网络所属团队是否被平台停用（控制面语义）：停用后
// Register/Sync 返回 network_suspended；网关可在中心不可达时继续按缓存运行，
// T4-A1 不承诺立即断流（硬处置须吊销节点）。
func (s *Server) suspendedResponse(ctx context.Context, teamID uint64) *protocol.Response {
	team, err := s.store.GetTeam(ctx, teamID)
	if errors.Is(err, store.ErrNotFound) {
		// 生产外键保证团队存在；缺失视为存储不一致并拒绝。
		s.log.Error("load team for network", "team_id", teamID, "err", err)
		return errResp("internal", "store failure")
	}
	if err != nil {
		s.log.Error("load team for network", "team_id", teamID, "err", err)
		return errResp("internal", "store failure")
	}
	if team.Suspended() {
		return errResp("network_suspended", fmt.Sprintf("team %d is suspended", teamID))
	}
	return nil
}

func (s *Server) handleRenew(ctx context.Context, remote peer.ID, req *protocol.RenewReq) *protocol.Response {
	if peer.ID(req.PeerId) != remote {
		return errResp("peer_mismatch", "peer_id must match the connection identity")
	}
	if err := s.store.TouchNode(ctx, remote.String(), time.Now(), req.ConfigRevision, req.RestartPending); err != nil {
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
	if errors.Is(err, store.ErrNotFound) || (err == nil && node.NetworkUID != requester.NetworkUID) {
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

	// region 与配额由中心配置填写（登记职责收敛为上报可达地址）
	rc, err := s.store.GetRelayConfig(ctx)
	if err != nil {
		s.log.Error("load relay config", "err", err)
		return errResp("internal", "store failure")
	}
	rec := store.Relay{
		PeerID:          remote.String(),
		Addrs:           req.Addrs,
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
		"addrs", len(req.Addrs),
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
	networkUID := requester.NetworkUID
	network, err := s.store.GetNetworkByUID(ctx, networkUID)
	if errors.Is(err, store.ErrNotFound) {
		return errResp("network_not_found", fmt.Sprintf("network %d does not exist", networkUID))
	}
	if err != nil {
		s.log.Error("load network", "network_uid", networkUID, "err", err)
		return errResp("internal", "store failure")
	}
	if resp := s.suspendedResponse(ctx, network.TeamID); resp != nil {
		return resp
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
	rev, err := s.store.Revision(ctx)
	if err != nil {
		s.log.Error("read revision", "err", err)
		return errResp("internal", "store failure")
	}
	resp := &protocol.SyncResp{Revision: rev, Network: network.ID}
	cfgP, err := s.effectiveNodeConfig(ctx, requester)
	if err != nil {
		s.log.Error("build effective config", "peer", remote.String(), "err", err)
		return errResp("internal", "store failure")
	}
	resp.Config = cfgP
	routeCount := 0
	for _, r := range routes {
		if r.NetworkUID != networkUID {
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
		if r.NetworkUID != networkUID {
			continue
		}
		aclCount++
		resp.Acl = append(resp.Acl, aclToProto(r))
	}
	s.log.Debug("sync served", "from", remote.String(), "network", network.ID, "network_uid", networkUID, "revision", rev, "routes", routeCount, "acl", aclCount)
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
func (s *Server) checkSubnetOverlap(ctx context.Context, networkUID uint64, self string, subnets []*net.IPNet) error {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	for _, n := range nodes {
		if n.PeerID == self || n.NetworkUID != networkUID {
			continue
		}
		for _, sstr := range n.ReachableSubnets {
			other, err := vnet.ParseSubnet(sstr)
			if err != nil {
				continue
			}
			for _, sub := range subnets {
				if vnet.Overlaps(sub, other) {
					return fmt.Errorf("subnet %s overlaps %s of peer %s in network %d", sub, sstr, n.PeerID, networkUID)
				}
			}
		}
	}
	return nil
}

func (s *Server) allocatedVnets(ctx context.Context, networkUID uint64) ([]*net.IPNet, error) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	var out []*net.IPNet
	for _, n := range nodes {
		if n.NetworkUID != networkUID {
			continue
		}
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
