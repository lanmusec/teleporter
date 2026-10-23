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
	active        *prometheus.GaugeVec
	connections   *prometheus.CounterVec
	bytes         *prometheus.CounterVec
	denials       *prometheus.CounterVec
	udpPackets    *prometheus.CounterVec
	udpActive     prometheus.Gauge
	udpTotal      *prometheus.CounterVec
	duration      *prometheus.HistogramVec
	auditReported prometheus.Counter
	auditDropped  prometheus.Counter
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
		udpActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_proxy_udp_associations_active", Help: "Active proxy UDP associations."}),
		udpTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_proxy_udp_associations_total", Help: "Proxy UDP associations opened."}, []string{"result"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "tgateway_proxy_connection_duration_seconds",
			Help:    "Proxy connection/association duration by protocol and path.",
			Buckets: []float64{0.001, 0.01, 0.1, 0.5, 1, 5, 30, 120, 600},
		}, []string{"protocol", "via"}),
		auditReported: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_proxy_audit_reported_total", Help: "Proxy audit events accepted by tcenter."}),
		auditDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_proxy_audit_dropped_total", Help: "Proxy audit events dropped or failed to report."}),
	}
	if reg != nil {
		reg.MustRegister(m.active, m.connections, m.bytes, m.denials, m.udpPackets,
			m.udpActive, m.udpTotal, m.duration, m.auditReported, m.auditDropped)
	}
	return m
}

type auditTarget struct {
	protocol string
	target   string
}

func (s *proxyServer) auditDeny(remote peer.ID, networkUID uint64, claims *devicecred.Claims, deviceID uint64, t auditTarget, code protocol.ProxyError_Code, reason string) {
	userID := uint64(0)
	if claims != nil {
		userID = claims.UserID
	}
	s.metrics.denials.WithLabelValues(proxyErrorName(code)).Inc()
	s.log.Warn("proxy deny",
		"peer", remote.String(),
		"user_id", userID,
		"device_id", deviceID,
		"network_uid", networkUID,
		"protocol", t.protocol,
		"target", t.target,
		"code", proxyErrorName(code),
		"reason", reason,
	)
	s.auditReport(&protocol.ProxyAuditEvent{
		Action: "proxy.deny", UserId: userID, DeviceId: deviceID, NetworkUid: networkUID,
		Protocol: t.protocol, Target: t.target, Result: "denied",
		Reason: proxyErrorName(code) + ": " + reason,
	})
}

func (s *proxyServer) auditOpen(remote peer.ID, networkUID uint64, claims *devicecred.Claims, deviceID uint64, t auditTarget, via string) {
	userID := uint64(0)
	if claims != nil {
		userID = claims.UserID
	}
	s.metrics.active.WithLabelValues(t.protocol).Inc()
	s.metrics.connections.WithLabelValues(t.protocol, "allowed").Inc()
	if t.protocol == "udp" {
		s.metrics.udpActive.Inc()
		s.metrics.udpTotal.WithLabelValues("allowed").Inc()
	}
	s.log.Info("proxy connect",
		"peer", remote.String(),
		"user_id", userID,
		"device_id", deviceID,
		"network_uid", networkUID,
		"protocol", t.protocol,
		"target", t.target,
		"via", via,
	)
	s.auditReport(&protocol.ProxyAuditEvent{
		Action: "proxy.connect", UserId: userID, DeviceId: deviceID, NetworkUid: networkUID,
		Protocol: t.protocol, Target: t.target, Result: "allowed", Via: via,
	})
}

func (s *proxyServer) auditClose(remote peer.ID, networkUID uint64, claims *devicecred.Claims, deviceID uint64, t auditTarget, up, down uint64, started time.Time, via string) {
	userID := uint64(0)
	if claims != nil {
		userID = claims.UserID
	}
	s.metrics.active.WithLabelValues(t.protocol).Dec()
	if t.protocol == "udp" {
		s.metrics.udpActive.Dec()
	}
	s.metrics.bytes.WithLabelValues(t.protocol, "up").Add(float64(up))
	s.metrics.bytes.WithLabelValues(t.protocol, "down").Add(float64(down))
	s.metrics.duration.WithLabelValues(t.protocol, via).Observe(time.Since(started).Seconds())
	duration := time.Since(started)
	s.log.Info("proxy close",
		"peer", remote.String(),
		"user_id", userID,
		"device_id", deviceID,
		"network_uid", networkUID,
		"protocol", t.protocol,
		"target", t.target,
		"bytes_up", up,
		"bytes_down", down,
		"duration", duration.String(),
		"via", via,
	)
	s.auditReport(&protocol.ProxyAuditEvent{
		Action: "proxy.close", UserId: userID, DeviceId: deviceID, NetworkUid: networkUID,
		Protocol: t.protocol, Target: t.target, BytesUp: up, BytesDown: down,
		DurationMs: uint64(duration.Milliseconds()), Result: "closed", Via: via,
	})
}

func (s *proxyServer) auditReport(ev *protocol.ProxyAuditEvent) {
	if s.audit != nil {
		s.audit.report(ev)
	}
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
