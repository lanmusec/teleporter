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

	"github.com/libp2p/go-libp2p/core/network"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/metrics"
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
	metrics  *gatewayMetrics
	relays   *relayManager
	ready    atomic.Bool

	mu           sync.RWMutex
	networkUID   uint64
	network      string
	revision     uint64
	mappings     []*proto.OverlayPrefixMapping
	lastClients  []*proto.OverlayClientBinding
	lastACL      []*proto.OverlayAclRule
	lastApplyKey string
	lastSync     time.Time
	lastError    string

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

	node, err := p2p.New(p2p.Options{
		IdentityKeyPath:      cfg.IdentityKey,
		ListenAddrs:          cfg.Listen,
		PrivateNetworkKey:    cfg.PrivateNetworkKey,
		Logger:               log,
		EnableRelayTransport: true,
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
		cfg:      cfg,
		log:      log,
		node:     node,
		overlay:  overlay,
		registry: registry,
		metrics:  newGatewayMetrics(),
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
	g.sessions = newSessionManager(log, g.metrics, g.dp.Write)
	defer g.sessions.Close()
	go serveHealth(ctx, cfg.HealthListen, &g.ready, g.status, log)

	if err := g.applySnapshot(ctx, mappings, nil, nil); err != nil {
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
		g.sessions.RouteTUN(buf[:n])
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
	g.mu.RUnlock()
	return map[string]any{
		"peer_id":       g.node.Host.ID().String(),
		"network":       network,
		"network_uid":   networkUID,
		"revision":      revision,
		"ready":         g.ready.Load(),
		"relays":        g.relays.Active(),
		"sessions":      g.sessions.Count(),
		"mappings":      mappings,
		"last_sync":     lastSync,
		"last_error":    lastErr,
		"tun":           g.cfg.TUN.Name,
		"lan_iface":     g.cfg.LanIface,
		"real_prefixes": g.cfg.RealPrefixes,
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

func (g *Gateway) ApplySnapshot(ctx context.Context, mappings []*proto.OverlayPrefixMapping, clients []*proto.OverlayClientBinding, acl []*proto.OverlayAclRule) error {
	return g.applySnapshot(ctx, mappings, clients, acl)
}

func (g *Gateway) applySnapshot(ctx context.Context, mappings []*proto.OverlayPrefixMapping, clients []*proto.OverlayClientBinding, acl []*proto.OverlayAclRule) error {
	reals, virtuals, err := parseMappings(mappings)
	if err != nil {
		return err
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
	key := snapshotKey(mappings, clients, acl)
	if key == g.lastApplyKey {
		g.metrics.revision.Set(float64(g.policyRevision()))
		g.metrics.relays.Set(float64(len(g.relays.Active())))
		g.setLastError(nil)
		return nil
	}
	if err := g.dp.Apply(ctx, mappings, clients, acl); err != nil {
		return err
	}
	g.sessions.SetState(virtuals, clients)
	g.mu.Lock()
	g.mappings = cloneMappings(mappings)
	g.lastApplyKey = key
	g.mu.Unlock()
	g.metrics.aclRules.Set(float64(len(acl)))
	g.metrics.revision.Set(float64(g.policyRevision()))
	g.metrics.relays.Set(float64(len(g.relays.Active())))
	g.setLastError(nil)
	return nil
}

func snapshotKey(mappings []*proto.OverlayPrefixMapping, clients []*proto.OverlayClientBinding, rules []*proto.OverlayAclRule) string {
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
	for _, r := range rules {
		if r == nil {
			continue
		}
		fmt.Fprintf(&b, "a=%s|%s|%s|%s|%s|%t|%d|%d|%d|%v;",
			r.GetDestPrefix(), r.GetSrcPrefix(), r.GetProtocol(), r.GetPorts(), r.GetAction(),
			r.GetEnabled(), r.GetPriority(), r.GetNotBefore(), r.GetNotAfter(), r.GetDeviceIds())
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

func parseMappings(mappings []*proto.OverlayPrefixMapping) ([]netip.Prefix, []netip.Prefix, error) {
	var reals, virtuals []netip.Prefix
	for _, m := range mappings {
		if m == nil {
			continue
		}
		real, err := netip.ParsePrefix(strings.TrimSpace(m.GetRealPrefix()))
		if err != nil {
			return nil, nil, fmt.Errorf("real prefix %q: %w", m.GetRealPrefix(), err)
		}
		virtual, err := netip.ParsePrefix(strings.TrimSpace(m.GetVirtualPrefix()))
		if err != nil {
			return nil, nil, fmt.Errorf("virtual prefix %q: %w", m.GetVirtualPrefix(), err)
		}
		reals = append(reals, real.Masked())
		virtuals = append(virtuals, virtual.Masked())
	}
	sort.Slice(reals, func(i, j int) bool { return reals[i].String() < reals[j].String() })
	sort.Slice(virtuals, func(i, j int) bool { return virtuals[i].String() < virtuals[j].String() })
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
