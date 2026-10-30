package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/metrics"
	"github.com/lanmusec/teleporter/shared/overlayaddr"
	"github.com/lanmusec/teleporter/shared/overlayclient"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
)

// Gateway is the running tgateway control/data plane.
type Gateway struct {
	cfg      *Config
	log      *slog.Logger
	node     *p2p.Node
	overlay  *overlayclient.Client
	registry *regclient.Client
	dp       datapath.DataPlane
	sessions *sessionManager
	sites    *siteManager
	metrics  *gatewayMetrics
	relays   *relayManager
	ready    atomic.Bool
	// siteMeshVirtual records that the startup prefix-NAT preflight passed, so
	// the gateway may advertise site-mesh-virtual-v1.
	siteMeshVirtual bool

	mu               sync.RWMutex
	networkUID       uint64
	network          string
	revision         uint64
	centerPub        libp2pcrypto.PubKey
	mappings         []*proto.OverlayPrefixMapping
	lastClients      []*proto.OverlayClientBinding
	lastAccessGrants []*proto.OverlayGatewayAccessGrant
	lastSites        []*proto.OverlaySite
	lastApplyKey     string
	lastSync         time.Time
	lastError        string

	registerMu sync.Mutex
	syncMu     sync.Mutex
}

// Cleanup removes datapath resources left by an unclean shutdown. The service
// must not be running when this is called.
func Cleanup(ctx context.Context, cfg *Config, log *slog.Logger) error {
	return datapath.CleanupJournal(ctx, cfg.StateCache+".datapath", log)
}

// Run starts tgateway and blocks until ctx is canceled.
func Run(ctx context.Context, cfg *Config, log *slog.Logger, connect []string) error {
	if runtime.GOOS != "linux" {
		return datapath.ErrUnsupported
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	stateDir := filepath.Dir(cfg.StateCache)
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	lock, err := acquireStateLock(filepath.Join(stateDir, "tgateway.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()

	siteMeshVirtual := false
	if cfg.SiteMesh.Enabled {
		if err := datapath.PreflightPrefixNAT(ctx); err != nil {
			return fmt.Errorf("site mesh virtual prefix NAT preflight failed: %w", err)
		}
		siteMeshVirtual = true
		log.Info("site mesh virtual prefix NAT preflight passed")
	}

	gater := p2p.NewOverlayGater(cfg.Direct.Enabled)
	directEnabled := cfg.EffectiveDirect()
	if cfg.Direct.Enabled && !directEnabled {
		log.Warn("direct data paths disabled under private network; set direct.psk_allowed to enable TCP hole punching")
	}
	gater.SetDirect(directEnabled)
	gm := newGatewayMetrics()
	punchEvents := make(chan peer.ID, 32)
	var punchHook func(*holepunch.Event)
	if directEnabled {
		punchHook = func(evt *holepunch.Event) {
			switch e := evt.Evt.(type) {
			case *holepunch.StartHolePunchEvt:
				gm.holePunch("start")
			case *holepunch.EndHolePunchEvt:
				if e.Success {
					gm.holePunch("success")
					select {
					case punchEvents <- evt.Remote:
					default:
					}
				} else {
					gm.holePunch("failure")
				}
			case *holepunch.DirectDialEvt:
				if !e.Success {
					gm.holePunch("direct_dial_failure")
				}
			}
		}
	}
	node, err := p2p.New(p2p.Options{
		IdentityKeyPath:      cfg.IdentityKey,
		ListenAddrs:          cfg.Listen,
		PrivateNetworkKey:    cfg.PrivateNetworkKey,
		Logger:               log,
		EnableRelayTransport: true,
		EnableHolePunching:   directEnabled,
		HolePunchHook:        punchHook,
		ConnectionGater:      gater,
	})
	if err != nil {
		return fmt.Errorf("start libp2p: %w", err)
	}
	defer node.Close()

	overlay, err := overlayclient.New(overlayclient.Options{
		Host:      node.Host,
		Endpoints: cfg.TcenterEndpoints,
		Logger:    log,
	})
	if err != nil {
		return err
	}
	registry, err := regclient.New(node.Host, cfg.TcenterEndpoints, log)
	if err != nil {
		return err
	}

	g := &Gateway{
		cfg:             cfg,
		log:             log,
		node:            node,
		overlay:         overlay,
		registry:        registry,
		metrics:         gm,
		siteMeshVirtual: siteMeshVirtual,
	}
	g.relays = newRelayManager(cfg, node, registry, log)

	go metrics.Serve(ctx, cfg.MetricsListen, g.metrics.registry, log)
	if len(connect) > 0 {
		go func() {
			if err := node.DialAndPing(ctx, log, connect); err != nil {
				log.Warn("debug connect failed", "err", err)
			}
		}()
	}

	log.Info("tgateway starting", "peer_id", node.Host.ID().String(), "listen", cfg.Listen, "real_prefixes", cfg.RealPrefixes)
	relays, err := g.relays.initial(ctx)
	if err != nil {
		return err
	}
	if err := g.registerNodeInitial(ctx, relays); err != nil {
		return err
	}
	mappings, err := g.registerOverlay(ctx, relays)
	if err != nil {
		return err
	}

	dp, err := datapath.New(datapath.Config{
		TunName:     cfg.TUN.Name,
		MTU:         cfg.TUN.MTU,
		LanIface:    cfg.LanIface,
		SnatAddress: cfg.SnatAddress,
		JournalPath: cfg.StateCache + ".datapath",
	}, log)
	if err != nil {
		return err
	}
	g.dp = dp
	defer g.dp.Close()
	g.sessions = newSessionManager(log, g.metrics, g.dp.Write, node.Host.ID(), g.centerPublicKey(), directEnabled)
	g.sessions.SetActiveSourcesHook(g.updateActiveSources)
	defer g.sessions.Close()
	if cfg.SiteMesh.Enabled {
		g.sites = newSiteManager(ctx, log, g.metrics, node.Host, g.dp.Write, cfg.SiteMesh,
			node.Host.ID(), cfg.TUN.MTU, gater, directEnabled, cfg.Direct.MigrationCooldown.D())
		defer g.sites.Close()
		node.Host.SetStreamHandler(proto.SiteDataID, g.sites.OpenInbound)
		defer node.Host.RemoveStreamHandler(proto.SiteDataID)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case pid := <-punchEvents:
					g.sites.RequestDirect(pid)
				}
			}
		}()
	}
	go serveHealth(ctx, cfg.HealthListen, &g.ready, g.status, log)

	if err := g.applySnapshot(ctx, mappings, nil, nil, nil, 0); err != nil {
		return fmt.Errorf("install initial datapath: %w", err)
	}
	node.Host.SetStreamHandler(proto.OverlayDataID, func(stream network.Stream) {
		g.sessions.Open(stream)
	})
	defer node.Host.RemoveStreamHandler(proto.OverlayDataID)

	g.relays.onChange = g.onRelayChange
	g.relays.start(ctx)
	go g.keepaliveLoop(ctx)
	go g.tunReader(ctx)

	if err := g.initialSync(ctx); err != nil {
		return err
	}
	go g.syncLoop(ctx)
	log.Info("tgateway ready", "network_uid", g.NetworkUID(), "network", g.Network(), "relays", g.relays.Active())

	<-ctx.Done()
	g.ready.Store(false)
	g.metrics.setReady(false)
	log.Info("tgateway stopping")
	if g.sites != nil {
		g.sites.Close()
	}
	g.sessions.Close()
	_ = g.dp.Close()
	return nil
}

func (g *Gateway) tunReader(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, err := g.dp.Read(buf)
		if err != nil {
			if ctx.Err() == nil {
				g.log.Warn("gateway TUN read stopped", "err", err)
			}
			return
		}
		packet := buf[:n]
		// Site destinations take precedence; anything else is either a client
		// VIP (session path) or dropped by the session manager.
		if g.sites != nil && g.sites.RouteTUN(packet) {
			continue
		}
		g.sessions.RouteTUN(packet)
	}
}

func (g *Gateway) NetworkUID() uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.networkUID
}

func (g *Gateway) Network() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.network
}

func (g *Gateway) status() any {
	g.mu.RLock()
	revision, network, networkUID, lastSync, lastErr := g.revision, g.network, g.networkUID, g.lastSync, g.lastError
	mappings := mappingStrings(g.mappings)
	accessGrants := accessGrantStrings(g.lastAccessGrants)
	g.mu.RUnlock()
	sites := g.sites.Snapshot()
	localPrefixes := g.sites.LocalPrefixes()
	siteRoutes := 0
	for _, site := range sites {
		siteRoutes += len(site.Prefixes)
	}
	translation := "disabled"
	if g.cfg.SiteMesh.Enabled && g.siteMeshVirtual {
		translation = "nft-prefix"
	}
	return map[string]any{
		"peer_id":          g.node.Host.ID().String(),
		"network":          network,
		"network_uid":      networkUID,
		"revision":         revision,
		"ready":            g.ready.Load(),
		"relays":           g.relays.Active(),
		"sessions":         g.sessions.Count(),
		"mappings":         mappings,
		"access_grants":    accessGrants,
		"site_mesh":        g.cfg.SiteMesh.Enabled,
		"site_translation": translation,
		"local_prefixes":   localPrefixes,
		"sites":            sites,
		"site_routes":      siteRoutes,
		"last_sync":        lastSync,
		"last_error":       lastErr,
		"tun":              g.cfg.TUN.Name,
		"lan_iface":        g.cfg.LanIface,
		"real_prefixes":    g.cfg.RealPrefixes,
	}
}

func (g *Gateway) setLastError(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err == nil {
		g.lastError = ""
		return
	}
	g.lastError = err.Error()
}

func (g *Gateway) initialSync(ctx context.Context) error {
	for {
		if err := g.syncOnce(ctx, 0, 0); err != nil {
			g.setLastError(err)
			g.log.Warn("initial gateway sync failed", "err", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(g.cfg.Sync.RetryInterval.D()):
			}
			continue
		}
		return nil
	}
}

func (g *Gateway) syncLoop(ctx context.Context) {
	g.mu.RLock()
	since := g.revision
	g.mu.RUnlock()
	for {
		wait := uint32(0)
		if d := g.cfg.Sync.Wait.D(); d >= time.Second {
			wait = uint32(d / time.Second)
		}
		if err := g.syncOnce(ctx, since, wait); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return
			}
			g.setLastError(err)
			g.log.Warn("gateway sync failed", "err", err)
			g.ready.Store(false)
			g.metrics.setReady(false)
			if isAuthError(err) {
				if rerr := g.recoverRegistration(ctx); rerr != nil {
					g.log.Warn("registration recovery failed", "err", rerr)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(g.cfg.Sync.RetryInterval.D()):
			}
			continue
		}
		g.mu.RLock()
		since = g.revision
		g.mu.RUnlock()
	}
}

func (g *Gateway) keepaliveLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := g.registerNode(ctx, g.relays.Active()); err != nil {
				g.log.Warn("registry keepalive failed", "err", err)
				continue
			}
			g.log.Debug("registry keepalive ok", "relays", len(g.relays.Active()))
		}
	}
}

func isAuthError(err error) bool {
	var perr *overlayclient.ProtocolError
	if !errors.As(err, &perr) {
		return false
	}
	return perr.Code == proto.OverlayError_CODE_UNAUTHENTICATED ||
		perr.Code == proto.OverlayError_CODE_NETWORK_FORBIDDEN
}

func (g *Gateway) ApplySnapshot(ctx context.Context, mappings []*proto.OverlayPrefixMapping,
	clients []*proto.OverlayClientBinding, accessGrants []*proto.OverlayGatewayAccessGrant,
	sites []*proto.OverlaySite, revision uint64) error {
	return g.applySnapshot(ctx, mappings, clients, accessGrants, sites, revision)
}

func (g *Gateway) applySnapshot(ctx context.Context, mappings []*proto.OverlayPrefixMapping,
	clients []*proto.OverlayClientBinding, accessGrants []*proto.OverlayGatewayAccessGrant,
	sites []*proto.OverlaySite, revision uint64) error {
	pairs, err := parseMappingPairs(mappings)
	if err != nil {
		return err
	}
	reals := make([]netip.Prefix, len(pairs))
	virtuals := make([]netip.Prefix, len(pairs))
	for i, pair := range pairs {
		reals[i] = pair.real
		virtuals[i] = pair.virtual
	}
	want, err := g.cfg.ParsedRealPrefixes()
	if err != nil {
		return err
	}
	sort.Slice(want, func(i, j int) bool { return want[i].String() < want[j].String() })
	if len(reals) != len(want) {
		return fmt.Errorf("center mappings (%d) do not match configured real prefixes (%d)", len(reals), len(want))
	}
	for i := range reals {
		if reals[i] != want[i] {
			return fmt.Errorf("center mapping real prefix %s does not match config %s", reals[i], want[i])
		}
	}

	var localPrefixes []sitePrefixConfig
	var siteConfigs []remoteSiteConfig
	var siteIssues []siteParseIssue
	if g.cfg.SiteMesh.Enabled {
		var localOK bool
		var localIssues []siteParseIssue
		localPrefixes, localIssues, localOK = parseLocalSite(sites, g.node.Host.ID(), pairs)
		siteIssues = append(siteIssues, localIssues...)
		if localOK {
			var remoteIssues []siteParseIssue
			siteConfigs, remoteIssues = parseRemoteSites(sites, g.node.Host.ID(), reals, virtuals, clientVirtualAddrs(clients))
			siteIssues = append(siteIssues, remoteIssues...)
		} else {
			// Fail closed: the local endpoint modes are missing or inconsistent,
			// so publish no remote site plan. tporter local DNAT still works.
			localPrefixes = nil
			g.log.Warn("site mesh isolated: local site mode unavailable",
				"issues", len(localIssues))
		}
	}
	sitePrefixes := make([]datapath.SitePrefix, 0, len(siteConfigs))
	for _, site := range siteConfigs {
		for _, prefix := range site.prefixes {
			sitePrefixes = append(sitePrefixes, datapath.SitePrefix{
				PeerID: site.peerID.String(),
				Prefix: prefix.WirePrefix(),
				Mode:   prefix.Mode,
			})
		}
	}
	datapathLocal := make([]datapath.LocalPrefix, 0, len(localPrefixes))
	for _, prefix := range localPrefixes {
		datapathLocal = append(datapathLocal, datapath.LocalPrefix{
			Real: prefix.Real, Virtual: prefix.Virtual, Mode: prefix.Mode,
		})
	}

	key := snapshotKey(mappings, clients, accessGrants, localPrefixes, siteConfigs, siteIssues)
	if key == g.lastApplyKey {
		g.sessions.SetState(revision, clients)
		g.mu.Lock()
		g.lastSites = cloneSites(sites)
		g.mu.Unlock()
		g.metrics.revision.Set(float64(g.policyRevision()))
		g.metrics.relays.Set(float64(len(g.relays.Active())))
		g.metrics.realAccessGrants.Set(float64(len(accessGrants)))
		g.metrics.setSitePrefixCounts(localPrefixes, siteConfigs)
		g.setLastError(nil)
		return nil
	}
	policy := datapath.Policy{
		Mappings:      mappings,
		Clients:       clients,
		AccessGrants:  accessGrants,
		LocalPrefixes: datapathLocal,
		Sites:         sitePrefixes,
	}
	if err := g.dp.Apply(ctx, policy); err != nil {
		g.metrics.datapathApplyError(err)
		return err
	}
	if g.sites != nil {
		g.sites.SetSites(localPrefixes, siteConfigs)
	}
	g.sessions.SetState(revision, clients)
	g.mu.Lock()
	g.mappings = cloneMappings(mappings)
	g.lastSites = cloneSites(sites)
	g.lastApplyKey = key
	g.mu.Unlock()
	for _, issue := range siteIssues {
		g.log.Warn("site prefix excluded from site mesh", "peer", issue.peer, "reason", issue.reason)
	}
	g.metrics.revision.Set(float64(g.policyRevision()))
	g.metrics.relays.Set(float64(len(g.relays.Active())))
	g.metrics.realAccessGrants.Set(float64(len(accessGrants)))
	g.metrics.setSitePrefixCounts(localPrefixes, siteConfigs)
	g.log.Info("site mesh applied", "enabled", g.cfg.SiteMesh.Enabled,
		"local_prefixes", len(localPrefixes), "sites", len(siteConfigs),
		"site_wire_prefixes", len(sitePrefixes), "excluded", len(siteIssues))
	g.setLastError(nil)
	return nil
}

func clientVirtualAddrs(clients []*proto.OverlayClientBinding) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(clients))
	out := make([]netip.Addr, 0, len(clients))
	for _, c := range clients {
		if c == nil {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(c.GetVirtualIp()))
		if err != nil || !addr.Is4() {
			continue
		}
		addr = addr.Unmap()
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

func snapshotKey(mappings []*proto.OverlayPrefixMapping, clients []*proto.OverlayClientBinding, accessGrants []*proto.OverlayGatewayAccessGrant, local []sitePrefixConfig, sites []remoteSiteConfig, siteIssues []siteParseIssue) string {
	var b strings.Builder
	for _, m := range mappings {
		if m != nil {
			fmt.Fprintf(&b, "p=%s>%s;", m.GetRealPrefix(), m.GetVirtualPrefix())
		}
	}
	for _, c := range clients {
		if c != nil {
			fmt.Fprintf(&b, "c=%d:%s:%x:%v;", c.GetDeviceId(), c.GetVirtualIp(), c.GetPeerId(), c.GetNetworks())
		}
	}
	for _, t := range accessGrants {
		if t != nil {
			fmt.Fprintf(&b, "t=%d:%s>%s:%t;", t.GetId(), t.GetRealAddress(), t.GetVirtualAddress(), t.GetEnabled())
		}
	}
	for _, prefix := range local {
		fmt.Fprintf(&b, "l=%s>%s|%s|%s;", prefix.Real, prefix.Virtual, prefix.Mode, prefix.ConflictGroup)
	}
	for _, site := range sites {
		fmt.Fprintf(&b, "s=%s|%s|%s|", site.peerID, site.region, strings.Join(site.relayAddrs, ","))
		for _, prefix := range site.prefixes {
			fmt.Fprintf(&b, "m=%s>%s|%s|%s|%s;",
				prefix.Real, prefix.Virtual, prefix.Mode, prefix.ConflictGroup, prefix.WirePrefix())
		}
	}
	if len(siteIssues) > 0 {
		sorted := append([]siteParseIssue(nil), siteIssues...)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].peer != sorted[j].peer {
				return sorted[i].peer < sorted[j].peer
			}
			return sorted[i].reason < sorted[j].reason
		})
		for _, issue := range sorted {
			fmt.Fprintf(&b, "i=%s|%s;", issue.peer, issue.reason)
		}
	}
	return b.String()
}

func (g *Gateway) policyRevision() uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.revision
}

func mappingStrings(mappings []*proto.OverlayPrefixMapping) []string {
	out := make([]string, 0, len(mappings))
	for _, m := range mappings {
		if m == nil {
			continue
		}
		out = append(out, m.GetVirtualPrefix()+" -> "+m.GetRealPrefix())
	}
	sort.Strings(out)
	return out
}

func accessGrantStrings(accessGrants []*proto.OverlayGatewayAccessGrant) []string {
	out := make([]string, 0, len(accessGrants))
	for _, t := range accessGrants {
		if t == nil || !t.GetEnabled() {
			continue
		}
		out = append(out, t.GetRealAddress()+" ("+t.GetVirtualAddress()+")")
	}
	sort.Strings(out)
	return out
}

type prefixPair struct {
	real    netip.Prefix
	virtual netip.Prefix
}

func parseMappingPairs(mappings []*proto.OverlayPrefixMapping) ([]prefixPair, error) {
	pairs := make([]prefixPair, 0, len(mappings))
	seenReal := make(map[netip.Prefix]struct{}, len(mappings))
	seenVirtual := make(map[netip.Prefix]struct{}, len(mappings))
	for _, m := range mappings {
		if m == nil {
			continue
		}
		real, err := netip.ParsePrefix(strings.TrimSpace(m.GetRealPrefix()))
		if err != nil {
			return nil, fmt.Errorf("real prefix %q: %w", m.GetRealPrefix(), err)
		}
		virtual, err := netip.ParsePrefix(strings.TrimSpace(m.GetVirtualPrefix()))
		if err != nil {
			return nil, fmt.Errorf("virtual prefix %q: %w", m.GetVirtualPrefix(), err)
		}
		real, err = overlayaddr.NormalizeReal("real prefix", real)
		if err != nil {
			return nil, err
		}
		virtual, err = overlayaddr.NormalizeVirtual("virtual prefix", virtual)
		if err != nil {
			return nil, err
		}
		if _, err := overlayaddr.MapPrefix(real, virtual); err != nil {
			return nil, err
		}
		if _, ok := seenReal[real]; ok {
			return nil, fmt.Errorf("duplicate real prefix %s", real)
		}
		if _, ok := seenVirtual[virtual]; ok {
			return nil, fmt.Errorf("duplicate virtual prefix %s", virtual)
		}
		seenReal[real] = struct{}{}
		seenVirtual[virtual] = struct{}{}
		pairs = append(pairs, prefixPair{real: real, virtual: virtual})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].real.String() < pairs[j].real.String() })
	return pairs, nil
}

func parseMappings(mappings []*proto.OverlayPrefixMapping) ([]netip.Prefix, []netip.Prefix, error) {
	pairs, err := parseMappingPairs(mappings)
	if err != nil {
		return nil, nil, err
	}
	reals := make([]netip.Prefix, len(pairs))
	virtuals := make([]netip.Prefix, len(pairs))
	for i, pair := range pairs {
		reals[i] = pair.real
		virtuals[i] = pair.virtual
	}
	return reals, virtuals, nil
}

func cloneMappings(mappings []*proto.OverlayPrefixMapping) []*proto.OverlayPrefixMapping {
	out := make([]*proto.OverlayPrefixMapping, 0, len(mappings))
	for _, m := range mappings {
		if m != nil {
			out = append(out, &proto.OverlayPrefixMapping{
				RealPrefix:    m.GetRealPrefix(),
				VirtualPrefix: m.GetVirtualPrefix(),
			})
		}
	}
	return out
}
