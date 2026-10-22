package gateway

import (
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/lanmusec/teleporter/shared/regclient"
)

// datapathCollector 把数据面原子计数导出为 Prometheus 指标（拉取时读取）。
type datapathCollector struct {
	packets *prometheus.Desc
	drops   *prometheus.Desc

	d *Datapath
}

func newDatapathCollector(d *Datapath) *datapathCollector {
	return &datapathCollector{
		packets: prometheus.NewDesc("tgateway_datapath_packets_total",
			"Data plane packet counters by direction.", []string{"dir"}, nil),
		drops: prometheus.NewDesc("tgateway_datapath_drops_total",
			"Dropped packets by reason.", []string{"reason"}, nil),
		d: d,
	}
}

func (col *datapathCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- col.packets
	ch <- col.drops
}

func (col *datapathCollector) Collect(ch chan<- prometheus.Metric) {
	metric := func(desc *prometheus.Desc, value float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, value, labels...)
	}
	metric(col.packets, float64(col.d.stats.rxFromLAN.Load()), "rx_lan")
	metric(col.packets, float64(col.d.stats.txToTunnel.Load()), "tx_tunnel")
	metric(col.packets, float64(col.d.stats.rxFromTunnel.Load()), "rx_tunnel")
	metric(col.packets, float64(col.d.stats.txToLAN.Load()), "tx_lan")
	metric(col.drops, float64(col.d.stats.dropLAN.Load()), "lan_unknown_dst")
	metric(col.drops, float64(col.d.stats.dropTunnel.Load()), "tunnel_invalid")
	metric(col.drops, float64(col.d.stats.dropSend.Load()), "send_failed")
	metric(col.drops, float64(col.d.stats.dropACL.Load()), "acl_denied")
}

// holePunchMetrics 打洞（连接面）指标，经 p2p HolePunchHook 喂入。
type holePunchMetrics struct {
	attempts prometheus.Counter
	success  prometheus.Counter
	failed   prometheus.Counter
	duration prometheus.Histogram
}

func newHolePunchMetrics() *holePunchMetrics {
	return &holePunchMetrics{
		attempts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_holepunch_attempts_total", Help: "DCUtR hole punch attempts observed."}),
		success: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_holepunch_success_total", Help: "DCUtR hole punches that upgraded to direct."}),
		failed: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_holepunch_failed_total", Help: "DCUtR hole punches that kept the relay path."}),
		duration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "tgateway_holepunch_duration_seconds",
			Help:    "DCUtR hole punch duration.",
			Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10},
		}),
	}
}

func (m *holePunchMetrics) observe(evt *holepunch.Event) {
	switch e := evt.Evt.(type) {
	case *holepunch.StartHolePunchEvt:
		m.attempts.Inc()
	case *holepunch.EndHolePunchEvt:
		m.duration.Observe(e.EllapsedTime.Seconds())
		if e.Success {
			m.success.Inc()
		} else {
			m.failed.Inc()
		}
	}
}

// relayMetrics 中继预留计数（连接面）。
type relayMetrics struct {
	ok     prometheus.Counter
	failed prometheus.Counter
}

func newRelayMetrics() *relayMetrics {
	return &relayMetrics{
		ok: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_relay_reservations_total", Help: "Successful relay reservations."}),
		failed: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_relay_reservation_failures_total", Help: "Failed relay reservations."}),
	}
}

// controlCollector 合并导出连接面（打洞/中继）与控制面状态指标。
type controlCollector struct {
	c *regclient.Client
	h *holePunchMetrics
	r *relayMetrics
}

func newControlCollector(c *regclient.Client, h *holePunchMetrics, r *relayMetrics) *controlCollector {
	return &controlCollector{c: c, h: h, r: r}
}

func (col *controlCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- col.h.attempts.Desc()
	ch <- col.h.success.Desc()
	ch <- col.h.failed.Desc()
	ch <- col.h.duration.Desc()
	ch <- col.r.ok.Desc()
	ch <- col.r.failed.Desc()
}

func (col *controlCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- col.h.attempts
	ch <- col.h.success
	ch <- col.h.failed
	ch <- col.h.duration
	ch <- col.r.ok
	ch <- col.r.failed
	rev := 0.0
	if st := col.c.State(); st != nil {
		rev = float64(st.Revision)
	}
	ch <- prometheus.MustNewConstMetric(prometheus.NewDesc(
		"tgateway_registry_revision", "Latest control-plane state revision.", nil, nil),
		prometheus.GaugeValue, rev)
}
