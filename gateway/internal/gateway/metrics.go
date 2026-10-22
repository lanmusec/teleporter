package gateway

import (
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/lanmusec/teleporter/shared/regclient"
)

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
