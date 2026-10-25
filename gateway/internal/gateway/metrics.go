package gateway

import "github.com/prometheus/client_golang/prometheus"

type gatewayMetrics struct {
	registry *prometheus.Registry

	ready      prometheus.Gauge
	syncTotal  prometheus.Counter
	syncErrors prometheus.Counter
	sessions   prometheus.Gauge
	revision   prometheus.Gauge
	relays     prometheus.Gauge
	aclRules   prometheus.Gauge
	packetsIn  prometheus.Counter
	packetsOut prometheus.Counter
	bytesIn    prometheus.Counter
	bytesOut   prometheus.Counter
	drops      *prometheus.CounterVec
}

func newGatewayMetrics() *gatewayMetrics {
	reg := prometheus.NewRegistry()
	m := &gatewayMetrics{
		registry: reg,
		ready: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_ready", Help: "1 when the gateway has registered, synced and installed its datapath.",
		}),
		syncTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_sync_total", Help: "Successful gateway_sync snapshots applied.",
		}),
		syncErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_sync_errors_total", Help: "Gateway_sync or apply failures.",
		}),
		sessions: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_sessions", Help: "Active overlay data streams.",
		}),
		revision: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_policy_revision", Help: "Last successfully applied overlay policy revision.",
		}),
		relays: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_relays", Help: "Relay reservations currently published to the center.",
		}),
		aclRules: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_acl_rules", Help: "Compiled ACL rules in the dynamic chain.",
		}),
		packetsIn: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_packets_in_total", Help: "Overlay packets accepted from clients.",
		}),
		packetsOut: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_packets_out_total", Help: "Overlay packets delivered to clients.",
		}),
		bytesIn: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_bytes_in_total", Help: "Overlay bytes accepted from clients.",
		}),
		bytesOut: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_bytes_out_total", Help: "Overlay bytes delivered to clients.",
		}),
		drops: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_drops_total", Help: "Dropped packets by reason.",
		}, []string{"reason"}),
	}
	reg.MustRegister(
		m.ready, m.syncTotal, m.syncErrors, m.sessions, m.revision, m.relays, m.aclRules,
		m.packetsIn, m.packetsOut, m.bytesIn, m.bytesOut, m.drops,
	)
	return m
}

func (m *gatewayMetrics) setReady(v bool) {
	if v {
		m.ready.Set(1)
		return
	}
	m.ready.Set(0)
}

func (m *gatewayMetrics) drop(reason string) { m.drops.WithLabelValues(reason).Inc() }
