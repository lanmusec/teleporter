package app

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/lanmusec/teleporter/center/internal/overlayapi"
)

// overlayMetrics exposes center overlay state at scrape time. State is read
// from the controller instead of being updated by every mutation, so metrics
// can never drift from the revision actually served to gateways and clients.
type overlayMetrics struct {
	registry     *prometheus.Registry
	leaseExpired *prometheus.CounterVec
}

func newOverlayMetrics(reg *prometheus.Registry, controller *overlayapi.Controller, gatewayTTL time.Duration) *overlayMetrics {
	m := &overlayMetrics{
		registry: reg,
		leaseExpired: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tcenter_overlay_lease_expired_total",
			Help: "Overlay leases expired by the center sweeper, by kind (client or gateway site).",
		}, []string{"kind"}),
	}
	reg.MustRegister(
		newOverlayStatsCollector(controller, gatewayTTL),
		m.leaseExpired,
	)
	for _, kind := range []string{"client", "gateway"} {
		m.leaseExpired.WithLabelValues(kind).Add(0)
	}
	return m
}

// expired records leases removed by a sweeper. A nil receiver is allowed so
// callers need no metrics-enabled branch.
func (m *overlayMetrics) expired(kind string, count int) {
	if m == nil || count <= 0 {
		return
	}
	m.leaseExpired.WithLabelValues(kind).Add(float64(count))
}

type overlayStatsCollector struct {
	controller *overlayapi.Controller
	gatewayTTL time.Duration

	networks          *prometheus.Desc
	clients           *prometheus.Desc
	sites             *prometheus.Desc
	onlineSites       *prometheus.Desc
	conflictGroups    *prometheus.Desc
	conflictPrefixes  *prometheus.Desc
	targets           *prometheus.Desc
	unmappableTargets *prometheus.Desc
	revision          *prometheus.Desc
}

func newOverlayStatsCollector(controller *overlayapi.Controller, gatewayTTL time.Duration) *overlayStatsCollector {
	return &overlayStatsCollector{
		controller: controller,
		gatewayTTL: gatewayTTL,
		networks: prometheus.NewDesc("tcenter_overlay_networks",
			"Networks with at least one overlay site, client or target.", nil, nil),
		clients: prometheus.NewDesc("tcenter_overlay_clients",
			"Overlay client bindings held by the center.", nil, nil),
		sites: prometheus.NewDesc("tcenter_overlay_sites",
			"Registered gateway sites.", nil, nil),
		onlineSites: prometheus.NewDesc("tcenter_overlay_sites_online",
			"Gateway sites whose last register/sync is within the gateway lease.", nil, nil),
		conflictGroups: prometheus.NewDesc("tcenter_overlay_conflict_groups",
			"Real-prefix conflict groups across all networks.", nil, nil),
		conflictPrefixes: prometheus.NewDesc("tcenter_overlay_conflict_prefixes",
			"Site prefixes assigned a virtual endpoint because of a conflict.", nil, nil),
		targets: prometheus.NewDesc("tcenter_overlay_targets",
			"Configured access targets across all networks.", nil, nil),
		unmappableTargets: prometheus.NewDesc("tcenter_overlay_targets_unmappable",
			"Configured targets whose owner site or real prefix cannot currently map them.", nil, nil),
		revision: prometheus.NewDesc("tcenter_overlay_revision",
			"Current overlay control-plane revision.", nil, nil),
	}
}

func (c *overlayStatsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.networks
	ch <- c.clients
	ch <- c.sites
	ch <- c.onlineSites
	ch <- c.conflictGroups
	ch <- c.conflictPrefixes
	ch <- c.targets
	ch <- c.unmappableTargets
	ch <- c.revision
}

func (c *overlayStatsCollector) Collect(ch chan<- prometheus.Metric) {
	onlineSince := time.Time{}
	if c.gatewayTTL > 0 {
		onlineSince = time.Now().Add(-c.gatewayTTL)
	}
	stats := c.controller.Stats(onlineSince)
	gauge := func(desc *prometheus.Desc, value float64) {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value)
	}
	gauge(c.networks, float64(stats.Networks))
	gauge(c.clients, float64(stats.Clients))
	gauge(c.sites, float64(stats.Sites))
	gauge(c.onlineSites, float64(stats.OnlineSites))
	gauge(c.conflictGroups, float64(stats.ConflictGroups))
	gauge(c.conflictPrefixes, float64(stats.ConflictPrefixes))
	gauge(c.targets, float64(stats.Targets))
	gauge(c.unmappableTargets, float64(stats.UnmappableTargets))
	gauge(c.revision, float64(stats.Revision))
}
