package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/proxyacl"
	"github.com/lanmusec/teleporter/shared/proxyproto"
	"github.com/lanmusec/teleporter/shared/regclient"
)

type stateProvider interface {
	State() *regclient.State
}

type proxyServer struct {
	host        host.Host
	client      stateProvider
	cfg         *Config
	log         *slog.Logger
	metrics     *proxyMetrics
	audit       *proxyAuditReporter
	active      atomic.Int64
	isDangerous func(net.IP) bool
}

func newProxyServer(h host.Host, client stateProvider, cfg *Config, log *slog.Logger, metrics *proxyMetrics) *proxyServer {
	return &proxyServer{
		host: h, client: client, cfg: cfg, log: log, metrics: metrics,
		isDangerous: proxyacl.IsDangerous,
	}
}

func (s *proxyServer) Start() {
	s.host.SetStreamHandler(libp2pprotocol.ID(protocol.ProxyID), s.handleStream)
	s.log.Info("proxy protocol serving", "protocol", protocol.ProxyID)
}

// proxyState 是处理一个代理连接所需的控制面快照。
type proxyState struct {
	networkUID  uint64
	centerPub   crypto.PubKey
	egress      []*net.IPNet
	acl         *proxyacl.Engine
	revoked     map[uint64]bool
	revision    uint64
	maxStreams  uint32
	idleTimeout time.Duration
	udpEnabled  bool
	isDangerous func(net.IP) bool
	resolve     func(context.Context, string) ([]net.IP, error)
}

func (s *proxyServer) snapshot() (*proxyState, error) {
	st := s.client.State()
	if st == nil || st.Config == nil {
		return nil, errors.New("no control state")
	}
	if st.NetworkUID == 0 {
		return nil, errors.New("control state has no network uid")
	}
	if len(st.CenterPublicKey) == 0 {
		return nil, errors.New("control state has no center public key")
	}
	centerPub, err := crypto.UnmarshalPublicKey(st.CenterPublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse center public key: %w", err)
	}
	egress := make([]*net.IPNet, 0, len(st.Config.EgressCidrs))
	for _, sstr := range st.Config.EgressCidrs {
		_, n, err := net.ParseCIDR(sstr)
		if err != nil {
			return nil, fmt.Errorf("parse egress %q: %w", sstr, err)
		}
		egress = append(egress, n)
	}
	rules := make([]proxyacl.Rule, 0, len(st.ProxyACL))
	for _, r := range st.ProxyACL {
		if r.NetworkUid != 0 && r.NetworkUid != st.NetworkUID {
			continue
		}
		rules = append(rules, proxyacl.Rule{
			ID:         r.Id,
			NetworkUID: r.NetworkUid,
			DestCIDR:   r.DestCidr,
			Protocol:   r.Protocol,
			Ports:      r.Ports,
			Enabled:    r.Enabled,
		})
	}
	acl, err := proxyacl.New(rules)
	if err != nil {
		return nil, fmt.Errorf("compile proxy acl: %w", err)
	}
	revoked := make(map[uint64]bool)
	if st.Revocations != nil {
		for _, id := range st.Revocations.DeviceIds {
			revoked[id] = true
		}
	}
	maxStreams := st.Config.GetProxy().GetMaxStreams()
	if maxStreams == 0 {
		maxStreams = s.cfg.Proxy.MaxStreams
	}
	idle := time.Duration(st.Config.GetProxy().GetIdleTimeoutSec()) * time.Second
	if idle <= 0 {
		idle = time.Duration(s.cfg.Proxy.IdleTimeoutSec) * time.Second
	}
	udp := s.cfg.Proxy.UDPEnabled
	if st.Config.GetProxy() != nil {
		udp = st.Config.GetProxy().GetUdpEnabled() && s.cfg.Proxy.UDPEnabled
	}
	return &proxyState{
		networkUID:  st.NetworkUID,
		centerPub:   centerPub,
		egress:      egress,
		acl:         acl,
		revoked:     revoked,
		revision:    st.Revision,
		maxStreams:  maxStreams,
		idleTimeout: idle,
		udpEnabled:  udp,
		isDangerous: s.isDangerous,
		resolve:     resolveTarget,
	}, nil
}

func (s *proxyServer) handleStream(stream network.Stream) {
	defer stream.Close()
	remote := stream.Conn().RemotePeer()

	st, err := s.snapshot()
	if err != nil {
		s.log.Warn("proxy state unavailable", "peer", remote.String(), "err", err)
		s.writeError(stream, protocol.ProxyError_CODE_INTERNAL, "gateway has no control state")
		return
	}
	maxStreams := int64(st.maxStreams)
	if maxStreams <= 0 {
		maxStreams = 1
	}
	if s.active.Add(1) > maxStreams {
		s.active.Add(-1)
		s.metrics.denials.WithLabelValues(proxyErrorName(protocol.ProxyError_CODE_LIMIT_EXCEEDED)).Inc()
		s.writeError(stream, protocol.ProxyError_CODE_LIMIT_EXCEEDED, "gateway stream limit reached")
		return
	}
	defer s.active.Add(-1)

	msg, err := proxyproto.ReadClient(stream)
	if err != nil {
		s.log.Warn("proxy read auth", "peer", remote.String(), "err", err)
		s.writeError(stream, protocol.ProxyError_CODE_INVALID_REQUEST, "expected authentication frame")
		return
	}
	auth := msg.GetAuth()
	if auth == nil {
		s.writeError(stream, protocol.ProxyError_CODE_INVALID_REQUEST, "expected authentication frame")
		return
	}
	claims, deviceID, code, reason := s.authenticate(st, remote, auth)
	if code != protocol.ProxyError_CODE_UNSPECIFIED {
		s.auditDeny(remote, st.networkUID, nil, deviceID, auditTarget{protocol: "auth", target: ""}, code, reason)
		s.writeError(stream, code, reason)
		return
	}
	if err := s.writeServer(stream, &protocol.ServerMessage{Kind: &protocol.ServerMessage_Auth{Auth: &protocol.AuthResponse{
		PolicyRevision: st.revision,
		UdpEnabled:     st.udpEnabled,
		MaxStreams:     st.maxStreams,
	}}}); err != nil {
		return
	}

	if err := stream.SetReadDeadline(time.Now().Add(st.idleTimeout)); err != nil {
		return
	}
	next, err := proxyproto.ReadClient(stream)
	if err != nil {
		s.log.Debug("proxy read request", "peer", remote.String(), "err", err)
		s.writeError(stream, protocol.ProxyError_CODE_INVALID_REQUEST, "expected CONNECT or UDP ASSOCIATE")
		return
	}
	switch {
	case next.GetConnect() != nil:
		s.handleConnect(stream, st, remote, claims, deviceID, next.GetConnect())
	case next.GetUdpAssociate() != nil:
		s.handleUDPAssociate(stream, st, remote, claims, deviceID)
	default:
		s.writeError(stream, protocol.ProxyError_CODE_INVALID_REQUEST, "expected CONNECT or UDP ASSOCIATE")
	}
}

func (s *proxyServer) authenticate(st *proxyState, remote peer.ID, auth *protocol.AuthRequest) (devicecred.Claims, uint64, protocol.ProxyError_Code, string) {
	cred, err := devicecred.Decode(auth.Credential)
	if err != nil {
		return devicecred.Claims{}, 0, protocol.ProxyError_CODE_UNAUTHENTICATED, "invalid device credential"
	}
	now := time.Now()
	if err := devicecred.VerifyForPeer(st.centerPub, cred, remote, now); err != nil {
		if errors.Is(err, devicecred.ErrExpired) {
			return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_CREDENTIAL_EXPIRED, "credential expired"
		}
		return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_UNAUTHENTICATED, "invalid device credential"
	}
	if err := devicecred.VerifyAuth(st.centerPub, cred, devicecred.ActionProxy, s.host.ID().String(), auth.Timestamp, auth.Signature, now); err != nil {
		if errors.Is(err, devicecred.ErrExpired) {
			return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_CREDENTIAL_EXPIRED, "credential expired"
		}
		return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_UNAUTHENTICATED, "invalid device signature"
	}
	if auth.Network != st.networkUID {
		return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_NETWORK_FORBIDDEN, "credential does not grant this network"
	}
	granted := false
	for _, uid := range cred.Networks {
		if uid == st.networkUID {
			granted = true
			break
		}
	}
	if !granted {
		return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_NETWORK_FORBIDDEN, "credential does not grant this network"
	}
	if st.revoked[cred.DeviceId] {
		return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_DEVICE_REVOKED, "device has been revoked"
	}
	claims, err := devicecred.ClaimsOf(cred)
	if err != nil {
		return devicecred.Claims{}, cred.DeviceId, protocol.ProxyError_CODE_UNAUTHENTICATED, "invalid device credential"
	}
	return claims, cred.DeviceId, protocol.ProxyError_CODE_UNSPECIFIED, ""
}

// authorize 解析目标并按危险地址、出口 CIDR、ProxyACL 逐 IP 校验，
// 返回可拨号的目标 IP。域名不会以域名形式拨号，避免 DNS rebinding。
func (st *proxyState) authorize(host string, port uint16, protocolName string) (net.IP, protocol.ProxyError_Code, string) {
	if port == 0 {
		return nil, protocol.ProxyError_CODE_INVALID_REQUEST, "invalid port"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolve := st.resolve
	if resolve == nil {
		resolve = resolveTarget
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, protocol.ProxyError_CODE_TARGET_UNREACHABLE, "target resolution failed"
	}
	egressOK := false
	for _, ip := range ips {
		if st.isDangerous(ip) {
			continue
		}
		if !st.inEgress(ip) {
			continue
		}
		egressOK = true
		if _, ok := st.acl.Allow(ip, protocolName, port); ok {
			return ip, protocol.ProxyError_CODE_UNSPECIFIED, ""
		}
	}
	if !egressOK {
		return nil, protocol.ProxyError_CODE_EGRESS_DENIED, "target outside gateway egress CIDRs"
	}
	return nil, protocol.ProxyError_CODE_ACL_DENIED, "target denied by proxy ACL"
}

func (st *proxyState) inEgress(ip net.IP) bool {
	for _, n := range st.egress {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func resolveTarget(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

func (s *proxyServer) writeServer(stream network.Stream, m *protocol.ServerMessage) error {
	_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return proxyproto.WriteServer(stream, m)
}

func (s *proxyServer) writeError(stream network.Stream, code protocol.ProxyError_Code, msg string) {
	_ = s.writeServer(stream, proxyproto.ErrorMessage(code, msg))
}

func connVia(stream network.Stream) string {
	if stream.Conn().Stat().Limited {
		return "relay"
	}
	return "direct"
}
