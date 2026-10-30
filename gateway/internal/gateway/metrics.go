package gateway

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
)

type gatewayMetrics struct {
	registry *prometheus.Registry

	ready            prometheus.Gauge
	syncTotal        prometheus.Counter
	syncErrors       prometheus.Counter
	sessions         prometheus.Gauge
	revision         prometheus.Gauge
	relays           prometheus.Gauge
	realAccessGrants prometheus.Gauge
	packetsIn        prometheus.Counter
	packetsOut       prometheus.Counter
	bytesIn          prometheus.Counter
	bytesOut         prometheus.Counter
	drops            *prometheus.CounterVec

	sites             prometheus.Gauge
	siteRoutes        prometheus.Gauge
	siteSessions      prometheus.Gauge
	siteInbound       prometheus.Gauge
	siteQueueDepth    prometheus.Gauge
	siteConnects      prometheus.Counter
	siteReconnects    prometheus.Counter
	siteConnectErrors prometheus.Counter
	sitePacketsIn     prometheus.Counter
	sitePacketsOut    prometheus.Counter
	siteBytesIn       prometheus.Counter
	siteBytesOut      prometheus.Counter
	siteDrops         *prometheus.CounterVec

	sitePrefixes          *prometheus.GaugeVec
	siteVirtualPacketsIn  prometheus.Counter
	siteVirtualPacketsOut prometheus.Counter
	datapathApplyErrors   *prometheus.CounterVec
	syncApplyDuration     prometheus.Histogram

	sessionAuth     *prometheus.CounterVec
	accessGrantHits *prometheus.CounterVec

	holePunchEvents    *prometheus.CounterVec
	datapathStreams    *prometheus.CounterVec
	datapathMigrations *prometheus.CounterVec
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
		realAccessGrants: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_real_access_grants", Help: "Enabled real access-grant /32s owned by this gateway.",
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
		sites: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_sites", Help: "Remote sites with at least one accepted wire prefix.",
		}),
		siteRoutes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_site_routes", Help: "Remote site wire prefixes installed as TUN routes (real or virtual by endpoint mode).",
		}),
		siteSessions: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_site_sessions", Help: "Active outbound site data streams.",
		}),
		siteInbound: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_site_inbound_streams", Help: "Active inbound site data streams.",
		}),
		siteQueueDepth: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "tgateway_site_queue_depth", Help: "Packets queued across outbound site streams.",
		}),
		siteConnects: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_connects_total", Help: "Successful outbound site stream connections.",
		}),
		siteReconnects: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_reconnects_total", Help: "Successful site stream reconnections.",
		}),
		siteConnectErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_connect_errors_total", Help: "Failed outbound site stream connections.",
		}),
		sitePacketsIn: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_packets_in_total", Help: "Packets accepted from remote site streams.",
		}),
		sitePacketsOut: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_packets_out_total", Help: "Packets delivered to remote site streams.",
		}),
		siteBytesIn: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_bytes_in_total", Help: "Bytes received from remote site streams.",
		}),
		siteBytesOut: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_bytes_out_total", Help: "Bytes delivered to remote site streams.",
		}),
		siteDrops: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_site_drops_total", Help: "Dropped site packets by reason.",
		}, []string{"reason"}),
		sitePrefixes: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "tgateway_site_prefixes",
			Help: "Site prefixes by side (local or remote) and endpoint mode.",
		}, []string{"side", "mode"}),
		siteVirtualPacketsIn: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_virtual_packets_in_total",
			Help: "Accepted site packets that carry a virtual endpoint and are translated by the local kernel.",
		}),
		siteVirtualPacketsOut: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "tgateway_site_virtual_packets_out_total",
			Help: "Sent site packets whose source was SNATed to the local virtual prefix.",
		}),
		datapathApplyErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_datapath_apply_errors_total",
			Help: "Failed datapath policy installations by failing stage (validation, nft or route).",
		}, []string{"stage"}),
		syncApplyDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "tgateway_sync_apply_seconds",
			Help:    "Time from a received gateway snapshot to a completed datapath apply.",
			Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
		}),
		sessionAuth: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_session_auth_total",
			Help: "Overlay session authorization results.",
		}, []string{"result"}),
		accessGrantHits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_access_grant_hits_total",
			Help: "Packets admitted by a signed access grant, by address mode.",
		}, []string{"mode"}),
		holePunchEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_holepunch_events_total",
			Help: "DCUtR events by result (start, success, failure, direct_dial_failure).",
		}, []string{"result"}),
		datapathStreams: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_datapath_streams_total",
			Help: "Accepted overlay data streams by plane (client, site) and path (direct, relay).",
		}, []string{"plane", "path"}),
		datapathMigrations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tgateway_datapath_migrations_total",
			Help: "Direct-path migration attempts by plane and result.",
		}, []string{"plane", "result"}),
	}
	reg.MustRegister(
		m.ready, m.syncTotal, m.syncErrors, m.sessions, m.revision, m.relays,
		m.realAccessGrants, m.packetsIn, m.packetsOut, m.bytesIn, m.bytesOut, m.drops,
		m.sites, m.siteRoutes, m.siteSessions, m.siteInbound, m.siteQueueDepth,
		m.siteConnects, m.siteReconnects, m.siteConnectErrors,
		m.sitePacketsIn, m.sitePacketsOut, m.siteBytesIn, m.siteBytesOut, m.siteDrops,
		m.sitePrefixes, m.siteVirtualPacketsIn, m.siteVirtualPacketsOut, m.datapathApplyErrors,
		m.syncApplyDuration,
		m.sessionAuth, m.accessGrantHits,
		m.holePunchEvents, m.datapathStreams, m.datapathMigrations,
	)
	for _, result := range []string{"start", "success", "failure", "direct_dial_failure"} {
		m.holePunchEvents.WithLabelValues(result).Add(0)
	}
	for _, plane := range []string{"client", "site"} {
		for _, path := range []string{"direct", "relay"} {
			m.datapathStreams.WithLabelValues(plane, path).Add(0)
		}
		for _, result := range []string{"success", "failed", "skipped"} {
			m.datapathMigrations.WithLabelValues(plane, result).Add(0)
		}
	}
	for _, side := range []string{"local", "remote"} {
		for _, mode := range []string{"real", "virtual"} {
			m.sitePrefixes.WithLabelValues(side, mode).Set(0)
		}
	}
	for _, stage := range []string{string(datapath.StageValidation), string(datapath.StageNft), string(datapath.StageRoute), "other"} {
		m.datapathApplyErrors.WithLabelValues(stage).Add(0)
	}
	for _, result := range []string{"ok", "invalid", "expired"} {
		m.sessionAuth.WithLabelValues(result).Add(0)
	}
	for _, mode := range []string{"virtual", "real"} {
		m.accessGrantHits.WithLabelValues(mode).Add(0)
	}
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

func (m *gatewayMetrics) sessionAuthResult(result string) {
	m.sessionAuth.WithLabelValues(result).Inc()
}

func (m *gatewayMetrics) accessGrantHit(mode string) {
	m.accessGrantHits.WithLabelValues(mode).Inc()
}

func (m *gatewayMetrics) siteDrop(reason string) { m.siteDrops.WithLabelValues(reason).Inc() }

func (m *gatewayMetrics) holePunch(result string) {
	m.holePunchEvents.WithLabelValues(result).Inc()
}

func (m *gatewayMetrics) datapathStream(plane, path string) {
	m.datapathStreams.WithLabelValues(plane, path).Inc()
}

func (m *gatewayMetrics) datapathMigration(plane, result string) {
	m.datapathMigrations.WithLabelValues(plane, result).Inc()
}

// datapathApplyError counts a failed Apply by its reported stage.
func (m *gatewayMetrics) datapathApplyError(err error) {
	stage := datapath.ErrorStage(err)
	switch stage {
	case string(datapath.StageValidation), string(datapath.StageNft), string(datapath.StageRoute):
	default:
		stage = "other"
	}
	m.datapathApplyErrors.WithLabelValues(stage).Inc()
}

func (m *gatewayMetrics) setSitePrefixCounts(local []sitePrefixConfig, sites []remoteSiteConfig) {
	counts := make(map[[2]string]float64, 4)
	for _, prefix := range local {
		counts[[2]string{"local", prefix.Mode}]++
	}
	for _, site := range sites {
		for _, prefix := range site.prefixes {
			counts[[2]string{"remote", prefix.Mode}]++
		}
	}
	for _, side := range []string{"local", "remote"} {
		for _, mode := range []string{"real", "virtual"} {
			m.sitePrefixes.WithLabelValues(side, mode).Set(counts[[2]string{side, mode}])
		}
	}
}
