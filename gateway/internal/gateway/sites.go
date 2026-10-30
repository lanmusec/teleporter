package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	lprotocol "github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayaddr"
	"github.com/lanmusec/teleporter/shared/overlaydata"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/relaysel"
)

const maxRemoteSites = 128

const (
	directMigrationFailureCap = 3
	maxInboundStreamsPerSite  = 4
)

const (
	siteModeReal    = "real"
	siteModeVirtual = "virtual"
)

func streamPath(relayed bool) string {
	if relayed {
		return "relay"
	}
	return "direct"
}

// sitePrefixConfig is one local or remote real/virtual pair together with the
// endpoint mode derived by the center. Exactly one wire prefix is routable:
// the real prefix in real mode, the virtual prefix in virtual mode.
type sitePrefixConfig struct {
	Real          netip.Prefix
	Virtual       netip.Prefix
	Mode          string
	ConflictGroup string
}

func (p sitePrefixConfig) WirePrefix() netip.Prefix {
	if p.Mode == siteModeVirtual {
		return p.Virtual
	}
	return p.Real
}

// remoteSiteConfig is the validated, locally usable view of one center site.
// prefixes retains both sides of every accepted pair for diagnostics and
// validation, but only WirePrefix is installed as a route.
type remoteSiteConfig struct {
	peerID     peer.ID
	region     string
	relayAddrs []string
	candidates []relaysel.Candidate
	prefixes   []sitePrefixConfig
}

// siteParseIssue records a site or prefix that was rejected from the mesh.
// Rejected data is fail-closed: it never reaches the datapath.
type siteParseIssue struct {
	peer   string
	reason string
}

func (p sitePrefixConfig) samePair(other sitePrefixConfig) bool {
	return p.Real == other.Real && p.Virtual == other.Virtual &&
		p.Mode == other.Mode && p.ConflictGroup == other.ConflictGroup
}

// parseLocalSite derives this gateway's per-prefix endpoint modes from its own
// center site entry. The entry must match every OverlayPrefixMapping exactly.
// Missing or inconsistent self data invalidates site mesh (the caller then
// publishes an empty remote plan) while tporter local mappings keep working.
func parseLocalSite(sites []*proto.OverlaySite, self peer.ID, pairs []prefixPair) ([]sitePrefixConfig, []siteParseIssue, bool) {
	var (
		found  *proto.OverlaySite
		issues []siteParseIssue
	)
	for _, site := range sites {
		if site == nil {
			continue
		}
		pid, err := peer.IDFromBytes(site.GetPeerId())
		if err != nil || pid == "" || pid != self {
			continue
		}
		if found != nil {
			issues = append(issues, siteParseIssue{peer: self.String(), reason: "duplicate self site entry"})
			return nil, issues, false
		}
		found = site
	}
	if found == nil {
		return nil, []siteParseIssue{{peer: self.String(), reason: "self site entry missing"}}, false
	}
	if !slices.Contains(found.GetCapabilities(), proto.CapabilitySiteMeshV1) {
		return nil, []siteParseIssue{{peer: self.String(), reason: "self site lacks " + proto.CapabilitySiteMeshV1}}, false
	}
	hasVirtual := slices.Contains(found.GetCapabilities(), proto.CapabilitySiteMeshVirtualV1)

	byReal := make(map[netip.Prefix]prefixPair, len(pairs))
	for _, pair := range pairs {
		byReal[pair.real] = pair
	}
	seen := make(map[netip.Prefix]struct{}, len(pairs))
	configs := make([]sitePrefixConfig, 0, len(pairs))
	invalid := false
	invalidPrefix := func(reason string) {
		invalid = true
		issues = append(issues, siteParseIssue{peer: self.String(), reason: reason})
	}
	for _, entry := range found.GetPrefixes() {
		if entry == nil {
			invalidPrefix("nil self site prefix")
			continue
		}
		real, err := netip.ParsePrefix(strings.TrimSpace(entry.GetRealPrefix()))
		if err != nil {
			invalidPrefix("invalid self real prefix " + entry.GetRealPrefix())
			continue
		}
		real, err = overlayaddr.NormalizeReal("self real prefix", real)
		if err != nil {
			invalidPrefix(err.Error())
			continue
		}
		virtual, verr := netip.ParsePrefix(strings.TrimSpace(entry.GetVirtualPrefix()))
		if verr != nil {
			invalidPrefix(fmt.Sprintf("invalid self virtual prefix %s", entry.GetVirtualPrefix()))
			continue
		}
		virtual, verr = overlayaddr.NormalizeVirtual("self virtual prefix", virtual)
		if verr != nil {
			invalidPrefix(verr.Error())
			continue
		}
		if _, err := overlayaddr.MapPrefix(real, virtual); err != nil {
			invalidPrefix(err.Error())
			continue
		}
		mapping, ok := byReal[real]
		if !ok || mapping.virtual != virtual {
			invalidPrefix(fmt.Sprintf("self prefix %s>%s does not match an overlay mapping", real, virtual))
			continue
		}
		mode := strings.TrimSpace(entry.GetMode())
		if mode != siteModeReal && mode != siteModeVirtual {
			invalidPrefix(fmt.Sprintf("self prefix %s has invalid mode %q", real, entry.GetMode()))
			continue
		}
		if mode == siteModeVirtual && !hasVirtual {
			invalidPrefix(fmt.Sprintf("self virtual prefix %s requires %s", real, proto.CapabilitySiteMeshVirtualV1))
			continue
		}
		if _, ok := seen[real]; ok {
			invalidPrefix(fmt.Sprintf("duplicate self prefix %s", real))
			continue
		}
		seen[real] = struct{}{}
		configs = append(configs, sitePrefixConfig{
			Real: real, Virtual: virtual, Mode: mode,
			ConflictGroup: strings.TrimSpace(entry.GetConflictGroup()),
		})
	}
	if len(configs) != len(pairs) {
		invalidPrefix(fmt.Sprintf("self site covers %d prefixes, center mappings have %d", len(configs), len(pairs)))
	}
	for _, pair := range pairs {
		if _, ok := seen[pair.real]; !ok {
			invalidPrefix(fmt.Sprintf("self site is missing mapping %s>%s", pair.real, pair.virtual))
		}
	}
	if invalid {
		return nil, issues, false
	}
	sort.Slice(configs, func(i, j int) bool { return configs[i].Real.String() < configs[j].Real.String() })
	return configs, issues, true
}

// parseRemoteSites converts the center site table into routable remote sites.
// Every accepted pair contributes exactly one wire route. A virtual site's
// nominal real prefix may overlap the local LAN (that is the conflict virtual
// mode resolves), but overlapping wire prefixes are rejected.
func parseRemoteSites(sites []*proto.OverlaySite, self peer.ID,
	localReals, localVirtuals []netip.Prefix, clientVIPs []netip.Addr) ([]remoteSiteConfig, []siteParseIssue) {
	if len(sites) == 0 {
		return nil, nil
	}
	var issues []siteParseIssue

	peerCounts := make(map[peer.ID]int, len(sites))
	for _, site := range sites {
		if site == nil {
			continue
		}
		pid, err := peer.IDFromBytes(site.GetPeerId())
		if err == nil && pid != "" && pid != self {
			peerCounts[pid]++
		}
	}

	configs := make([]remoteSiteConfig, 0, len(sites))
	for _, site := range sites {
		if site == nil {
			continue
		}
		pid, err := peer.IDFromBytes(site.GetPeerId())
		if err != nil || pid == "" {
			issues = append(issues, siteParseIssue{peer: "<invalid>", reason: "invalid peer id"})
			continue
		}
		if pid == self {
			continue
		}
		if !slices.Contains(site.GetCapabilities(), proto.CapabilitySiteMeshV1) {
			continue
		}
		if peerCounts[pid] > 1 {
			issues = append(issues, siteParseIssue{peer: pid.String(), reason: "duplicate site"})
			continue
		}
		if len(configs) >= maxRemoteSites {
			issues = append(issues, siteParseIssue{peer: pid.String(), reason: "too many remote sites"})
			continue
		}
		candidates, err := relaysel.Build(pid, site.GetRelayAddrs())
		if err != nil {
			issues = append(issues, siteParseIssue{peer: pid.String(), reason: "relay addresses: " + err.Error()})
			continue
		}
		hasVirtual := slices.Contains(site.GetCapabilities(), proto.CapabilitySiteMeshVirtualV1)
		cfg := remoteSiteConfig{
			peerID:     pid,
			region:     site.GetRegion(),
			relayAddrs: append([]string(nil), site.GetRelayAddrs()...),
			candidates: candidates,
		}
		seenReal := make(map[netip.Prefix]sitePrefixConfig, len(site.GetPrefixes()))
		invalidSite := false
		for _, entry := range site.GetPrefixes() {
			if entry == nil {
				continue
			}
			real, err := netip.ParsePrefix(strings.TrimSpace(entry.GetRealPrefix()))
			if err != nil {
				issues = append(issues, siteParseIssue{peer: pid.String(), reason: "invalid real prefix " + entry.GetRealPrefix()})
				continue
			}
			real, err = overlayaddr.NormalizeReal("site real prefix", real)
			if err != nil {
				issues = append(issues, siteParseIssue{peer: pid.String(), reason: err.Error()})
				continue
			}
			virtual, err := netip.ParsePrefix(strings.TrimSpace(entry.GetVirtualPrefix()))
			if err != nil {
				issues = append(issues, siteParseIssue{peer: pid.String(), reason: "invalid virtual prefix " + entry.GetVirtualPrefix()})
				continue
			}
			virtual, err = overlayaddr.NormalizeVirtual("site virtual prefix", virtual)
			if err != nil {
				issues = append(issues, siteParseIssue{peer: pid.String(), reason: err.Error()})
				continue
			}
			if _, err := overlayaddr.MapPrefix(real, virtual); err != nil {
				issues = append(issues, siteParseIssue{peer: pid.String(), reason: err.Error()})
				continue
			}
			mode := strings.TrimSpace(entry.GetMode())
			if mode != siteModeReal && mode != siteModeVirtual {
				issues = append(issues, siteParseIssue{
					peer: pid.String(), reason: fmt.Sprintf("prefix %s has invalid mode %q", real, entry.GetMode()),
				})
				continue
			}
			pair := sitePrefixConfig{
				Real: real, Virtual: virtual, Mode: mode,
				ConflictGroup: strings.TrimSpace(entry.GetConflictGroup()),
			}
			if existing, ok := seenReal[real]; ok {
				if existing.samePair(pair) {
					continue
				}
				issues = append(issues, siteParseIssue{
					peer: pid.String(), reason: fmt.Sprintf("prefix %s appears with conflicting pairs", real),
				})
				invalidSite = true
				break
			}
			if mode == siteModeVirtual && !hasVirtual {
				issues = append(issues, siteParseIssue{
					peer:   pid.String(),
					reason: fmt.Sprintf("virtual prefix %s requires %s", virtual, proto.CapabilitySiteMeshVirtualV1),
				})
				continue
			}
			seenReal[real] = pair
			cfg.prefixes = append(cfg.prefixes, pair)
		}
		if invalidSite {
			continue
		}
		if len(cfg.prefixes) == 0 {
			continue
		}
		sort.Slice(cfg.prefixes, func(i, j int) bool {
			if cmp := cfg.prefixes[i].Real.Addr().Compare(cfg.prefixes[j].Real.Addr()); cmp != 0 {
				return cmp < 0
			}
			return cfg.prefixes[i].Real.Bits() < cfg.prefixes[j].Real.Bits()
		})
		if internalWireConflict(cfg.prefixes) {
			issues = append(issues, siteParseIssue{
				peer: pid.String(), reason: "wire prefixes overlap within the site",
			})
			continue
		}
		configs = append(configs, cfg)
	}
	if len(configs) == 0 {
		return nil, issues
	}
	sort.Slice(configs, func(i, j int) bool { return configs[i].peerID.String() < configs[j].peerID.String() })

	type candidate struct {
		site int
		pair sitePrefixConfig
	}
	var entries []candidate
	for i := range configs {
		for _, pair := range configs[i].prefixes {
			entries = append(entries, candidate{site: i, pair: pair})
		}
	}
	rejected := make(map[int]string)
	for i := range entries {
		wire := entries[i].pair.WirePrefix()
		if prefixConflicts(wire, localReals) {
			rejected[i] = "overlaps a local real prefix"
			continue
		}
		if prefixConflicts(wire, localVirtuals) {
			rejected[i] = "overlaps a local virtual prefix"
			continue
		}
		for _, vip := range clientVIPs {
			if wire.Contains(vip) {
				rejected[i] = "overlaps an active client VIP"
				break
			}
		}
		if _, ok := rejected[i]; ok {
			continue
		}
		for j := i + 1; j < len(entries); j++ {
			if !wire.Overlaps(entries[j].pair.WirePrefix()) {
				continue
			}
			// Ambiguous wire prefixes can never select a single mode. Dropping
			// both is safer than picking a winner.
			rejected[i] = "overlaps another remote site wire prefix"
			rejected[j] = "overlaps another remote site wire prefix"
		}
	}
	accepted := make(map[int][]sitePrefixConfig, len(configs))
	for i, entry := range entries {
		if reason, ok := rejected[i]; ok {
			wire := entry.pair.WirePrefix()
			issues = append(issues, siteParseIssue{
				peer:   configs[entry.site].peerID.String(),
				reason: fmt.Sprintf("%s mode=%s: %s", wire, entry.pair.Mode, reason),
			})
			continue
		}
		accepted[entry.site] = append(accepted[entry.site], entry.pair)
	}
	out := make([]remoteSiteConfig, 0, len(configs))
	for i := range configs {
		prefixes := accepted[i]
		if len(prefixes) == 0 {
			continue
		}
		sort.Slice(prefixes, func(a, b int) bool {
			return prefixes[a].Real.String() < prefixes[b].Real.String()
		})
		configs[i].prefixes = prefixes
		out = append(out, configs[i])
	}
	return out, issues
}

func internalWireConflict(prefixes []sitePrefixConfig) bool {
	for i := range prefixes {
		for j := i + 1; j < len(prefixes); j++ {
			if prefixes[i].WirePrefix().Overlaps(prefixes[j].WirePrefix()) {
				return true
			}
		}
	}
	return false
}

func prefixConflicts(prefix netip.Prefix, existing []netip.Prefix) bool {
	for _, other := range existing {
		if prefix.Overlaps(other) {
			return true
		}
	}
	return false
}

func usableUnicast(addr netip.Addr) bool {
	if !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
		return false
	}
	return addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// reservedForPrefix rejects the network and directed-broadcast address of the
// configured LAN prefix. Without this a remote site could inject a broadcast
// into the local LAN by targeting the prefix broadcast address.
func reservedForPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if !prefix.Contains(addr) {
			continue
		}
		masked := prefix.Masked()
		if addr == masked.Addr() || addr == prefixBroadcast(prefix) {
			return true
		}
	}
	return false
}

func prefixBroadcast(prefix netip.Prefix) netip.Addr {
	addr := prefix.Masked().Addr().As4()
	for bit := prefix.Bits(); bit < 32; bit++ {
		addr[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(addr)
}

func sameSiteConfig(a, b remoteSiteConfig) bool {
	return a.peerID == b.peerID && a.region == b.region &&
		slices.Equal(a.relayAddrs, b.relayAddrs) && slices.Equal(a.prefixes, b.prefixes)
}

type siteRoute struct {
	prefix netip.Prefix
	mode   string
	site   *remoteSite
}

type sitePrefixStatus struct {
	Real          string `json:"real_prefix"`
	Virtual       string `json:"virtual_prefix"`
	Wire          string `json:"wire_prefix"`
	Mode          string `json:"mode"`
	ConflictGroup string `json:"conflict_group,omitempty"`
}

type siteStatus struct {
	PeerID        string             `json:"peer_id"`
	Region        string             `json:"region,omitempty"`
	RealPrefixes  []string           `json:"real_prefixes,omitempty"`
	Prefixes      []sitePrefixStatus `json:"prefixes,omitempty"`
	RelayAddrs    []string           `json:"relay_addrs,omitempty"`
	Connected     bool               `json:"connected"`
	LastConnected string             `json:"last_connected,omitempty"`
	LastError     string             `json:"last_error,omitempty"`
	Reconnects    uint64             `json:"reconnects"`
	QueueDepth    int                `json:"queue_depth"`
}

// siteManager owns one outbound relayed stream per remote site and validates
// packets in both directions. Inbound streams are read-only: each side sends
// only on its own outbound stream.
type siteManager struct {
	ctx      context.Context
	log      *slog.Logger
	metrics  *gatewayMetrics
	host     host.Host
	gater    *p2p.RelayOnlyGater
	writeTUN func([]byte) error
	cfg      SiteMeshConfig
	self     peer.ID
	mtu      int

	directEnabled  bool
	directCooldown time.Duration
	mu             sync.RWMutex
	local          []sitePrefixConfig
	sites          map[peer.ID]*remoteSite
	routes         []siteRoute
	inbound        map[peer.ID]map[network.Stream]struct{}
	closed         bool
	wg             sync.WaitGroup
	queued         atomic.Int64
}

type remoteSite struct {
	mgr    *siteManager
	cfg    remoteSiteConfig
	ctx    context.Context
	cancel context.CancelFunc
	queue  chan []byte

	mu            sync.Mutex
	active        network.Stream
	lastError     string
	lastConnected time.Time
	reconnects    uint64

	direct          bool
	preferDirect    bool
	fastRetry       bool
	lastMigrate     time.Time
	migrateFailures int
}

func newSiteManager(ctx context.Context, log *slog.Logger, metrics *gatewayMetrics, host host.Host,
	writeTUN func([]byte) error, cfg SiteMeshConfig, self peer.ID, mtu int,
	gater *p2p.RelayOnlyGater, directEnabled bool, directCooldown time.Duration) *siteManager {
	return &siteManager{
		ctx:            ctx,
		log:            log,
		metrics:        metrics,
		host:           host,
		gater:          gater,
		writeTUN:       writeTUN,
		cfg:            cfg,
		self:           self,
		mtu:            mtu,
		directEnabled:  directEnabled,
		directCooldown: directCooldown,
		sites:          make(map[peer.ID]*remoteSite),
		inbound:        make(map[peer.ID]map[network.Stream]struct{}),
	}
}

// SetSites atomically replaces the local prefix modes and the remote site
// table. Unchanged sites keep their stream; changed or new sites start a fresh
// relayed stream; removed sites are stopped. local is replaced in the same lock
// so inbound/outbound validation never observes a half-updated mode.
func (m *siteManager) SetSites(local []sitePrefixConfig, configs []remoteSiteConfig) {
	if m == nil {
		return
	}
	localCopy := append([]sitePrefixConfig(nil), local...)
	next := make(map[peer.ID]*remoteSite, len(configs))
	var started []*remoteSite
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	for _, cfg := range configs {
		if existing := m.sites[cfg.peerID]; existing != nil && sameSiteConfig(existing.cfg, cfg) {
			next[cfg.peerID] = existing
			continue
		}
		ctx, cancel := context.WithCancel(m.ctx)
		site := &remoteSite{
			mgr: m, cfg: cfg, ctx: ctx, cancel: cancel,
			queue: make(chan []byte, m.cfg.QueueSize),
		}
		next[cfg.peerID] = site
		started = append(started, site)
		m.wg.Add(1)
	}
	routes := make([]siteRoute, 0, len(configs))
	for _, site := range next {
		for _, prefix := range site.cfg.prefixes {
			routes = append(routes, siteRoute{
				prefix: prefix.WirePrefix(), mode: prefix.Mode, site: site,
			})
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].prefix.Bits() != routes[j].prefix.Bits() {
			return routes[i].prefix.Bits() > routes[j].prefix.Bits()
		}
		return routes[i].prefix.Addr().Compare(routes[j].prefix.Addr()) < 0
	})
	previous := m.sites
	m.local = localCopy
	m.sites = next
	m.routes = routes
	m.mu.Unlock()

	// Keep the connection gater in sync before any site dialer starts. This
	// is what prevents an identify-learned LAN address from becoming a direct
	// gateway connection on the next reconnect.
	if m.gater != nil {
		ids := make([]peer.ID, 0, len(next))
		for id := range next {
			ids = append(ids, id)
		}
		m.gater.SetGateways(ids)
	}

	for id, site := range previous {
		if next[id] != site {
			site.stop()
		}
	}
	for _, site := range started {
		go site.run()
	}
	m.metrics.sites.Set(float64(len(next)))
	m.metrics.siteRoutes.Set(float64(len(routes)))
}

// OpenInbound handles a remote site's SiteDataID stream. The stream is
// read-only and accepted only from a currently known site-mesh peer.
func (m *siteManager) OpenInbound(stream network.Stream) {
	if m == nil {
		stream.Reset()
		return
	}
	if !p2p.IsRelayed(stream.Conn()) && !m.directEnabled {
		m.metrics.siteDrop("inbound_direct_disabled")
		stream.Reset()
		return
	}
	pid := stream.Conn().RemotePeer()
	m.mu.Lock()
	site := m.sites[pid]
	if m.closed || site == nil {
		m.mu.Unlock()
		m.metrics.siteDrop("inbound_unknown_site")
		stream.Reset()
		return
	}
	if len(m.inbound[pid]) >= maxInboundStreamsPerSite {
		m.mu.Unlock()
		m.metrics.siteDrop("inbound_stream_limit")
		stream.Reset()
		return
	}
	if m.inbound[pid] == nil {
		m.inbound[pid] = make(map[network.Stream]struct{})
	}
	m.inbound[pid][stream] = struct{}{}
	m.mu.Unlock()

	m.metrics.siteInbound.Inc()
	m.metrics.datapathStream("site", streamPath(p2p.IsRelayed(stream.Conn())))
	go m.readInbound(site, stream)
}

func (m *siteManager) readInbound(site *remoteSite, stream network.Stream) {
	defer func() {
		m.removeInbound(site.cfg.peerID, stream)
		_ = stream.Close()
		m.metrics.siteInbound.Dec()
	}()
	for {
		packet, err := overlaydata.ReadFrame(stream)
		if err != nil {
			if errors.Is(err, overlaydata.ErrFragmented) {
				m.metrics.siteDrop("inbound_fragment")
			} else if errors.Is(err, overlaydata.ErrBadPacket) {
				m.metrics.siteDrop("inbound_malformed")
			}
			return
		}
		m.metrics.sitePacketsIn.Inc()
		m.metrics.siteBytesIn.Add(float64(len(packet)))
		if !m.validateInbound(site, packet) {
			continue
		}
		if err := m.writeTUN(packet); err != nil {
			m.metrics.siteDrop("inbound_tun_write")
			m.log.Warn("site packet TUN write failed", "site", site.cfg.peerID.String(), "err", err)
			return
		}
	}
}

func (m *siteManager) validateInbound(site *remoteSite, packet []byte) bool {
	if !m.current(site) {
		m.metrics.siteDrop("site_removed")
		return false
	}
	local := m.localSnapshot()
	if reason := inboundDropReason(site.cfg, local, packet, m.mtu); reason != "" {
		m.metrics.siteDrop(reason)
		return false
	}
	if inboundUsesVirtual(site.cfg, local, packet) {
		m.metrics.siteVirtualPacketsIn.Inc()
	}
	return true
}

// inboundUsesVirtual reports whether the packet carries a virtual endpoint on
// either side, which means the kernel will apply prefix DNAT (local side) or
// the sending site applied prefix SNAT (remote side).
func inboundUsesVirtual(cfg remoteSiteConfig, local []sitePrefixConfig, packet []byte) bool {
	src, dst, err := packetEndpoints(packet)
	if err != nil {
		return false
	}
	if prefix, ok := wirePrefixFor(cfg.prefixes, src); ok && prefix.Mode == siteModeVirtual {
		return true
	}
	prefix, ok := wirePrefixFor(local, dst)
	return ok && prefix.Mode == siteModeVirtual
}

// inboundDropReason applies the endpoint-mode rules to one inbound packet. The
// source must be the sending site's wire prefix and the destination must be one
// of this site's wire prefixes; the two modes are independent, so all four
// real/virtual combinations are valid.
func inboundDropReason(cfg remoteSiteConfig, local []sitePrefixConfig, packet []byte, mtu int) string {
	if mtu > 0 && len(packet) > mtu {
		return "inbound_oversized"
	}
	src, dst, err := packetEndpoints(packet)
	if err != nil {
		if errors.Is(err, overlaydata.ErrFragmented) {
			return "inbound_fragment"
		}
		return "inbound_malformed"
	}
	if !usableUnicast(src) || !usableUnicast(dst) {
		return "inbound_invalid_address"
	}
	if reservedForWirePrefix(cfg.prefixes, src) || reservedForWirePrefix(local, dst) {
		return "inbound_reserved_address"
	}
	if _, ok := wirePrefixFor(cfg.prefixes, src); !ok {
		if pairContains(cfg.prefixes, src) {
			return "inbound_mode_mismatch"
		}
		return "inbound_source_spoof"
	}
	if _, ok := wirePrefixFor(local, dst); !ok {
		if pairContains(local, dst) {
			return "inbound_mode_mismatch"
		}
		return "inbound_destination_not_local"
	}
	return ""
}

func (m *siteManager) current(site *remoteSite) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.closed && m.sites[site.cfg.peerID] == site
}

func (m *siteManager) localSnapshot() []sitePrefixConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.local
}

func (m *siteManager) removeInbound(pid peer.ID, stream network.Stream) {
	m.mu.Lock()
	if streams := m.inbound[pid]; streams != nil {
		delete(streams, stream)
		if len(streams) == 0 {
			delete(m.inbound, pid)
		}
	}
	m.mu.Unlock()
}

func (m *siteManager) closeInbound(pid peer.ID) {
	m.mu.Lock()
	streams := m.inbound[pid]
	delete(m.inbound, pid)
	m.mu.Unlock()
	for stream := range streams {
		_ = stream.Reset()
	}
}

type outboundDecision struct {
	site    *remoteSite
	reason  string
	handled bool
	// virtual records that the source was SNATed into this site's virtual
	// prefix, so the packet carries a virtual endpoint on the wire.
	virtual bool
}

// RouteTUN sends one TUN packet to the remote site owning its destination.
// By the time the gateway reads the TUN packet, postrouting has already
// applied site SNAT, so the source is this site's wire prefix (virtual for a
// virtual-mode local prefix). Packets that do not target a remote wire prefix
// belong to the tporter path and are left to the session manager.
func (m *siteManager) RouteTUN(packet []byte) bool {
	if m == nil {
		return false
	}
	decision := m.classifyOutbound(packet)
	if !decision.handled {
		return false
	}
	if decision.reason != "" {
		m.metrics.siteDrop(decision.reason)
		return true
	}
	if decision.virtual {
		m.metrics.siteVirtualPacketsOut.Inc()
	}
	if decision.site != nil {
		decision.site.send(packet)
	}
	return true
}

func (m *siteManager) classifyOutbound(packet []byte) outboundDecision {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return outboundDecision{}
	}
	rawDst := netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	m.mu.RLock()
	local := m.local
	routes := m.routes
	m.mu.RUnlock()
	route, ok := lookupRoute(routes, rawDst)
	if !ok {
		return outboundDecision{}
	}
	decision := outboundDecision{site: route.site, handled: true}
	if m.mtu > 0 && len(packet) > m.mtu {
		decision.reason = "outbound_oversized"
		return decision
	}
	src, dst, err := packetEndpoints(packet)
	if err != nil {
		if errors.Is(err, overlaydata.ErrFragmented) {
			decision.reason = "outbound_fragment"
		} else {
			decision.reason = "outbound_malformed"
		}
		return decision
	}
	if !usableUnicast(src) {
		decision.reason = "outbound_source_not_local"
		return decision
	}
	if !usableUnicast(dst) {
		decision.reason = "outbound_invalid_destination"
		return decision
	}
	localPrefix, ok := wirePrefixFor(local, src)
	if !ok {
		if pairContains(local, src) {
			decision.reason = "outbound_mode_mismatch"
		} else {
			decision.reason = "outbound_source_not_local"
		}
		return decision
	}
	if localPrefix.Mode == siteModeVirtual {
		decision.virtual = true
		real, err := overlayaddr.UnmapAddr(src, localPrefix.Virtual, localPrefix.Real)
		if err != nil || !usableUnicast(real) {
			decision.reason = "outbound_virtual_unmap"
			return decision
		}
		if reservedForPrefix([]netip.Prefix{localPrefix.Real}, real) {
			decision.reason = "outbound_reserved_address"
			return decision
		}
	}
	if reservedForWirePrefix(local, src) || reservedForPrefix([]netip.Prefix{route.prefix}, dst) {
		decision.reason = "outbound_reserved_address"
		return decision
	}
	return decision
}

func lookupRoute(routes []siteRoute, dst netip.Addr) (siteRoute, bool) {
	for _, route := range routes {
		if route.prefix.Contains(dst) {
			return route, true
		}
	}
	return siteRoute{}, false
}

func wirePrefixFor(prefixes []sitePrefixConfig, addr netip.Addr) (sitePrefixConfig, bool) {
	for _, prefix := range prefixes {
		if prefix.WirePrefix().Contains(addr) {
			return prefix, true
		}
	}
	return sitePrefixConfig{}, false
}

func pairContains(prefixes []sitePrefixConfig, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Real.Contains(addr) || prefix.Virtual.Contains(addr) {
			return true
		}
	}
	return false
}

func reservedForWirePrefix(prefixes []sitePrefixConfig, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		wire := prefix.WirePrefix()
		if !wire.Contains(addr) {
			continue
		}
		if addr == wire.Masked().Addr() || addr == prefixBroadcast(wire) {
			return true
		}
	}
	return false
}

func (m *siteManager) updateQueueDepth() {
	if m == nil {
		return
	}
	m.metrics.siteQueueDepth.Set(float64(m.queued.Load()))
}

// LocalPrefixes returns this gateway's validated endpoint-mode table for the
// status endpoint and cached diagnostics.
func (m *siteManager) LocalPrefixes() []sitePrefixStatus {
	if m == nil {
		return nil
	}
	local := m.localSnapshot()
	out := make([]sitePrefixStatus, 0, len(local))
	for _, prefix := range local {
		out = append(out, sitePrefixStatus{
			Real:          prefix.Real.String(),
			Virtual:       prefix.Virtual.String(),
			Wire:          prefix.WirePrefix().String(),
			Mode:          prefix.Mode,
			ConflictGroup: prefix.ConflictGroup,
		})
	}
	return out
}

func (m *siteManager) Snapshot() []siteStatus {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	sites := make([]*remoteSite, 0, len(m.sites))
	for _, site := range m.sites {
		sites = append(sites, site)
	}
	m.mu.RUnlock()
	out := make([]siteStatus, 0, len(sites))
	for _, site := range sites {
		site.mu.Lock()
		connected := site.active != nil
		lastError := site.lastError
		lastConnected := site.lastConnected
		reconnects := site.reconnects
		site.mu.Unlock()
		status := siteStatus{
			PeerID:     site.cfg.peerID.String(),
			Region:     site.cfg.region,
			RelayAddrs: append([]string(nil), site.cfg.relayAddrs...),
			Connected:  connected,
			LastError:  lastError,
			Reconnects: reconnects,
			QueueDepth: len(site.queue),
		}
		if len(site.cfg.prefixes) > 0 {
			status.RealPrefixes = make([]string, len(site.cfg.prefixes))
			status.Prefixes = make([]sitePrefixStatus, len(site.cfg.prefixes))
			for i, prefix := range site.cfg.prefixes {
				status.RealPrefixes[i] = prefix.Real.String()
				status.Prefixes[i] = sitePrefixStatus{
					Real:          prefix.Real.String(),
					Virtual:       prefix.Virtual.String(),
					Wire:          prefix.WirePrefix().String(),
					Mode:          prefix.Mode,
					ConflictGroup: prefix.ConflictGroup,
				}
			}
		}
		if !lastConnected.IsZero() {
			status.LastConnected = lastConnected.UTC().Format(time.RFC3339)
		}
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}

func (m *siteManager) Count() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sites)
}

func (m *siteManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	sites := make([]*remoteSite, 0, len(m.sites))
	for _, site := range m.sites {
		sites = append(sites, site)
	}
	var streams []network.Stream
	for _, set := range m.inbound {
		for stream := range set {
			streams = append(streams, stream)
		}
	}
	m.inbound = nil
	m.sites = make(map[peer.ID]*remoteSite)
	m.routes = nil
	m.mu.Unlock()

	for _, site := range sites {
		site.stop()
	}
	for _, stream := range streams {
		_ = stream.Reset()
	}
	m.wg.Wait()
	m.metrics.sites.Set(0)
	m.metrics.siteRoutes.Set(0)
	m.metrics.siteSessions.Set(0)
	m.queued.Store(0)
	m.updateQueueDepth()
}

func (s *remoteSite) requestDirect() {
	if s.mgr == nil || !s.mgr.directEnabled || s.ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	if s.direct || time.Since(s.lastMigrate) < s.mgr.directCooldown ||
		s.migrateFailures >= directMigrationFailureCap {
		s.mu.Unlock()
		return
	}
	s.lastMigrate = time.Now()
	s.preferDirect = true
	s.fastRetry = true
	stream := s.active
	s.mu.Unlock()
	s.mgr.log.Info("holepunch succeeded; reconnecting site stream for direct path",
		"site", s.cfg.peerID.String(), "region", s.cfg.region)
	if stream != nil {
		_ = stream.Close()
	}
}

// RequestDirect asks the outbound stream for pid to migrate to a direct path.
func (m *siteManager) RequestDirect(pid peer.ID) {
	if m == nil || !m.directEnabled {
		return
	}
	m.mu.RLock()
	site := m.sites[pid]
	m.mu.RUnlock()
	if site != nil {
		site.requestDirect()
	}
}

func (s *remoteSite) run() {
	defer s.mgr.wg.Done()
	minBackoff := s.mgr.cfg.MinBackoff.D()
	maxBackoff := s.mgr.cfg.MaxBackoff.D()
	backoff := minBackoff
	connections := uint64(0)
	for {
		if s.ctx.Err() != nil {
			return
		}
		stream, err := s.open()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.setError(err)
			s.mgr.metrics.siteConnectErrors.Inc()
			s.mgr.log.Warn("site stream connect failed",
				"site", s.cfg.peerID.String(), "region", s.cfg.region, "err", err)
			if err := s.wait(backoff); err != nil {
				return
			}
			backoff = nextBackoff(backoff, minBackoff, maxBackoff)
			continue
		}
		backoff = minBackoff
		s.setActive(stream)
		s.mgr.metrics.siteSessions.Inc()
		s.mgr.metrics.siteConnects.Inc()
		if connections > 0 {
			s.mgr.metrics.siteReconnects.Inc()
			s.mu.Lock()
			s.reconnects++
			s.mu.Unlock()
		}
		connections++
		s.mgr.log.Info("site stream ready", "site", s.cfg.peerID.String(), "region", s.cfg.region)

		err = s.streamLoop(stream)
		s.clearActive(stream)
		s.mgr.metrics.siteSessions.Dec()
		s.drainQueue()
		_ = stream.Close()
		s.mu.Lock()
		fast := s.fastRetry
		s.fastRetry = false
		s.mu.Unlock()
		if s.ctx.Err() != nil {
			return
		}
		if fast {
			// Planned close for a direct-path migration; keep the direct
			// connection and reconnect immediately.
			backoff = minBackoff
			continue
		}
		s.setError(err)
		s.mgr.log.Warn("site stream ended", "site", s.cfg.peerID.String(), "err", err)
		// Force a fresh relayed dial instead of reusing a dead connection.
		_ = s.mgr.host.Network().ClosePeer(s.cfg.peerID)
		if err := s.wait(backoff); err != nil {
			return
		}
		backoff = nextBackoff(backoff, minBackoff, maxBackoff)
	}
}

func nextBackoff(current, min, max time.Duration) time.Duration {
	if current < min {
		current = min
	}
	next := current * 2
	if next > max {
		next = max
	}
	if next < min {
		next = min
	}
	return next
}

func (s *remoteSite) open() (network.Stream, error) {
	if len(s.cfg.candidates) == 0 {
		return nil, errors.New("no relay candidates")
	}
	addrs := make([]ma.Multiaddr, 0, len(s.cfg.candidates))
	for _, candidate := range s.cfg.candidates {
		addr, err := ma.NewMultiaddr(candidate.Circuit)
		if err != nil {
			return nil, fmt.Errorf("parse circuit %q: %w", candidate.Circuit, err)
		}
		addrs = append(addrs, addr)
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.mgr.cfg.ConnectTimeout.D())
	defer cancel()
	s.mu.Lock()
	prefer := s.preferDirect
	s.mu.Unlock()
	ps := s.mgr.host.Peerstore()
	if !s.mgr.directEnabled {
		// Relay-only: identify over a relayed connection also learns the peer's
		// direct listen addresses. Drop them so a reconnect cannot prefer a
		// direct dial; the connection gater enforces the same rule.
		ps.ClearAddrs(s.cfg.peerID)
	}
	for _, addr := range addrs {
		ps.AddAddr(s.cfg.peerID, addr, peerstore.TempAddrTTL)
	}
	if err := s.mgr.host.Connect(ctx, peer.AddrInfo{ID: s.cfg.peerID, Addrs: addrs}); err != nil {
		return nil, fmt.Errorf("connect via relay: %w", err)
	}
	sctx := network.WithAllowLimitedConn(ctx, "tgateway.site-mesh")
	stream, err := s.mgr.host.NewStream(sctx, s.cfg.peerID, lprotocol.ID(proto.SiteDataID))
	if err != nil {
		return nil, fmt.Errorf("open site stream: %w", err)
	}
	relayed := p2p.IsRelayed(stream.Conn())
	if !relayed && !s.mgr.directEnabled {
		_ = stream.Reset()
		return nil, errors.New("direct site connection rejected: direct mode is disabled")
	}
	s.mu.Lock()
	s.direct = !relayed
	s.preferDirect = false
	if relayed && prefer {
		s.migrateFailures++
	}
	s.mu.Unlock()
	s.mgr.metrics.datapathStream("site", streamPath(relayed))
	if !relayed {
		s.mgr.metrics.datapathMigration("site", "success")
		s.mgr.log.Info("site data path upgraded to direct",
			"site", s.cfg.peerID.String(), "region", s.cfg.region)
	} else if prefer {
		s.mgr.metrics.datapathMigration("site", "failed")
		s.mgr.log.Warn("holepunch upgrade fell back to relay",
			"site", s.cfg.peerID.String(), "region", s.cfg.region)
	}
	return stream, nil
}

func (s *remoteSite) streamLoop(stream network.Stream) error {
	readErr := make(chan error, 1)
	go func() {
		// The outbound stream is send-only; reading detects closure. Any
		// unexpected data is discarded and counted.
		for {
			if _, err := overlaydata.ReadFrame(stream); err != nil {
				readErr <- err
				return
			}
			s.mgr.metrics.siteDrop("outbound_unexpected_data")
		}
	}()
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case err := <-readErr:
			return err
		case packet := <-s.queue:
			s.mgr.queued.Add(-1)
			s.mgr.updateQueueDepth()
			if err := overlaydata.WriteFrame(stream, packet); err != nil {
				return err
			}
			s.mgr.metrics.sitePacketsOut.Inc()
			s.mgr.metrics.siteBytesOut.Add(float64(len(packet)))
		}
	}
}

func (s *remoteSite) send(packet []byte) {
	s.mu.Lock()
	active := s.active
	s.mu.Unlock()
	if active == nil {
		s.mgr.metrics.siteDrop("site_disconnected")
		return
	}
	select {
	case s.queue <- append([]byte(nil), packet...):
		s.mgr.queued.Add(1)
		s.mgr.updateQueueDepth()
	case <-s.ctx.Done():
		s.mgr.metrics.siteDrop("site_disconnected")
	default:
		s.mgr.metrics.siteDrop("site_queue_full")
	}
}

func (s *remoteSite) drainQueue() {
	for {
		select {
		case <-s.queue:
			s.mgr.queued.Add(-1)
		default:
			s.mgr.updateQueueDepth()
			return
		}
	}
}

func (s *remoteSite) setActive(stream network.Stream) {
	s.mu.Lock()
	s.active = stream
	s.lastError = ""
	s.lastConnected = time.Now().UTC()
	s.mu.Unlock()
}

func (s *remoteSite) clearActive(stream network.Stream) {
	s.mu.Lock()
	if s.active == stream {
		s.active = nil
	}
	s.mu.Unlock()
}

func (s *remoteSite) setError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	s.lastError = err.Error()
	s.mu.Unlock()
}

func (s *remoteSite) wait(d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *remoteSite) stop() {
	s.cancel()
	s.mu.Lock()
	active := s.active
	s.active = nil
	s.mu.Unlock()
	if active != nil {
		_ = active.Reset()
	}
	s.mgr.closeInbound(s.cfg.peerID)
	s.drainQueue()
}
