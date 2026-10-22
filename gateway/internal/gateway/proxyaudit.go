package gateway

import (
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
)

// proxyMetrics 是代理数据面的 Prometheus 指标（连接/字节/拒绝/UDP）。
type proxyMetrics struct {
	active      *prometheus.GaugeVec
	connections *prometheus.CounterVec
	bytes       *prometheus.CounterVec
	denials     *prometheus.CounterVec
	udpPackets  *prometheus.CounterVec
}

func newProxyMetrics(reg prometheus.Registerer) *proxyMetrics {
	m := &proxyMetrics{
		active: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "tgateway_proxy_streams_active", Help: "Active proxy streams by protocol."}, []string{"protocol"}),
		connections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_proxy_connections_total", Help: "Proxy connections by protocol and result."}, []string{"protocol", "result"}),
		bytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_proxy_bytes_total", Help: "Proxy bytes by protocol and direction."}, []string{"protocol", "direction"}),
		denials: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_proxy_denials_total", Help: "Proxy denials by reason."}, []string{"reason"}),
		udpPackets: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_proxy_udp_packets_total", Help: "Proxy UDP packets by direction."}, []string{"direction"}),
	}
	if reg != nil {
		reg.MustRegister(m.active, m.connections, m.bytes, m.denials, m.udpPackets)
	}
	return m
}

type auditTarget struct {
	protocol string
	target   string
}

func (s *proxyServer) auditDeny(remote peer.ID, claims *devicecred.Claims, deviceID uint64, t auditTarget, code protocol.ProxyError_Code, reason string) {
	userID := uint64(0)
	if claims != nil {
		userID = claims.UserID
	}
	s.metrics.denials.WithLabelValues(proxyErrorName(code)).Inc()
	s.log.Warn("proxy deny",
		"peer", remote.String(),
		"user_id", userID,
		"device_id", deviceID,
		"protocol", t.protocol,
		"target", t.target,
		"code", proxyErrorName(code),
		"reason", reason,
	)
}

func (s *proxyServer) auditOpen(remote peer.ID, claims *devicecred.Claims, deviceID uint64, t auditTarget) {
	userID := uint64(0)
	if claims != nil {
		userID = claims.UserID
	}
	s.metrics.active.WithLabelValues(t.protocol).Inc()
	s.metrics.connections.WithLabelValues(t.protocol, "allowed").Inc()
	s.log.Info("proxy connect",
		"peer", remote.String(),
		"user_id", userID,
		"device_id", deviceID,
		"protocol", t.protocol,
		"target", t.target,
	)
}

func (s *proxyServer) auditClose(remote peer.ID, claims *devicecred.Claims, deviceID uint64, t auditTarget, up, down uint64, started time.Time, via string) {
	userID := uint64(0)
	if claims != nil {
		userID = claims.UserID
	}
	s.metrics.active.WithLabelValues(t.protocol).Dec()
	s.metrics.bytes.WithLabelValues(t.protocol, "up").Add(float64(up))
	s.metrics.bytes.WithLabelValues(t.protocol, "down").Add(float64(down))
	s.log.Info("proxy close",
		"peer", remote.String(),
		"user_id", userID,
		"device_id", deviceID,
		"protocol", t.protocol,
		"target", t.target,
		"bytes_up", up,
		"bytes_down", down,
		"duration", time.Since(started).String(),
		"via", via,
	)
}

func proxyErrorName(code protocol.ProxyError_Code) string {
	switch code {
	case protocol.ProxyError_CODE_UNAUTHENTICATED:
		return "unauthenticated"
	case protocol.ProxyError_CODE_CREDENTIAL_EXPIRED:
		return "credential_expired"
	case protocol.ProxyError_CODE_DEVICE_REVOKED:
		return "device_revoked"
	case protocol.ProxyError_CODE_NETWORK_FORBIDDEN:
		return "network_forbidden"
	case protocol.ProxyError_CODE_ACL_DENIED:
		return "acl_denied"
	case protocol.ProxyError_CODE_EGRESS_DENIED:
		return "egress_denied"
	case protocol.ProxyError_CODE_TARGET_UNREACHABLE:
		return "target_unreachable"
	case protocol.ProxyError_CODE_UDP_DISABLED:
		return "udp_disabled"
	case protocol.ProxyError_CODE_INVALID_REQUEST:
		return "invalid_request"
	case protocol.ProxyError_CODE_LIMIT_EXCEEDED:
		return "limit_exceeded"
	case protocol.ProxyError_CODE_INTERNAL:
		return "internal"
	default:
		return "unknown"
	}
}

func logAttrTarget(protocol, target string) auditTarget {
	return auditTarget{protocol: protocol, target: target}
}
