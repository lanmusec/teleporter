package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
)

type relayEndpoint struct {
	full     string
	info     peer.AddrInfo
	region   string
	reserved *circuit.Reservation
	// connIDs identifies the relay connections that existed when the
	// reservation was granted. A relay restart drops them even when libp2p
	// reconnects, so the cached reservation must be renewed.
	connIDs []string
}

// reservationRefreshBefore renews the relay-v2 reservation before its TTL
// expires. The relay's reservation TTL (default 1h) is independent from the
// libp2p connection's liveness, so a live relay ping alone does not prove the
// gateway is still dialable through /p2p-circuit.
const reservationRefreshBefore = 5 * time.Minute

type relayManager struct {
	cfg      *Config
	node     *p2p.Node
	registry *regclient.Client
	log      *slog.Logger
	onChange func(context.Context, []string) error

	mu         sync.Mutex
	known      []relayEndpoint
	active     map[string]*relayEndpoint
	registered []string
}

func newRelayManager(cfg *Config, node *p2p.Node, registry *regclient.Client, log *slog.Logger) *relayManager {
	return &relayManager{
		cfg:      cfg,
		node:     node,
		registry: registry,
		log:      log,
		active:   make(map[string]*relayEndpoint),
	}
}

// initial discovers and reserves relays until at least one is active.
func (r *relayManager) initial(ctx context.Context) ([]string, error) {
	for {
		endpoints, err := r.discover(ctx)
		if err != nil {
			r.log.Warn("relay discovery failed", "err", err)
		}
		r.mu.Lock()
		r.known = endpoints
		r.mu.Unlock()
		for i := range endpoints {
			if err := r.reserve(ctx, &endpoints[i]); err != nil {
				r.log.Warn("relay reservation failed", "relay", endpoints[i].full, "err", err)
				continue
			}
			r.mu.Lock()
			r.active[endpoints[i].full] = &endpoints[i]
			r.mu.Unlock()
			r.log.Info("relay reserved", "relay", endpoints[i].full)
		}
		active := r.Active()
		if len(active) > 0 {
			r.mu.Lock()
			r.registered = append([]string(nil), active...)
			r.mu.Unlock()
			r.log.Info("relays reserved", "active", len(active), "relays", active)
			return active, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func (r *relayManager) start(ctx context.Context) {
	go r.healthLoop(ctx)
	go r.discoveryLoop(ctx)
}

func (r *relayManager) discoveryLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.Relay.DiscoveryInterval.D())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			endpoints, err := r.discover(ctx)
			if err != nil {
				r.log.Warn("relay refresh failed", "err", err)
				continue
			}
			r.mu.Lock()
			known := make(map[string]struct{}, len(r.known))
			for _, e := range r.known {
				known[e.full] = struct{}{}
			}
			for _, e := range endpoints {
				if _, ok := known[e.full]; ok {
					continue
				}
				r.known = append(r.known, e)
			}
			r.mu.Unlock()
		}
	}
}

func (r *relayManager) healthLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.Relay.HealthInterval.D())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.check(ctx)
		}
	}
}

func (r *relayManager) check(ctx context.Context) {
	r.mu.Lock()
	known := append([]relayEndpoint(nil), r.known...)
	r.mu.Unlock()
	changed := false
	for i := range known {
		full := known[i].full
		r.mu.Lock()
		ep := r.active[full]
		r.mu.Unlock()
		if ep != nil {
			now := time.Now()
			pingOK := relayPing(ctx, r.node, ep.info)
			connOK := reservationConnAlive(r.node, ep)
			if pingOK && connOK && !reservationNeedsRefresh(ep.reserved, now) {
				continue
			}
			if pingOK && !connOK {
				r.log.Warn("relay connection changed; refreshing reservation", "relay", full)
			}
			// Refresh near TTL expiry even if the relay connection is healthy.
			// Close the relay connection first so the relay can replace the
			// existing reservation cleanly.
			_ = r.node.Host.Network().ClosePeer(ep.info.ID)
			if err := r.reserve(ctx, &known[i]); err == nil {
				r.mu.Lock()
				r.active[full] = &known[i]
				r.mu.Unlock()
				if pingOK {
					expires := "unknown"
					if known[i].reserved != nil {
						expires = known[i].reserved.Expiration.UTC().Format(time.RFC3339)
					}
					r.log.Info("relay reservation refreshed", "relay", full, "expires", expires)
				} else {
					r.log.Warn("relay re-reserved", "relay", full)
				}
				continue
			}
			if ep.reserved != nil && now.Before(ep.reserved.Expiration) {
				// The old reservation is still valid; retry on the next tick.
				r.log.Warn("relay reservation refresh failed; keeping current reservation until expiry", "relay", full)
				continue
			}
			r.mu.Lock()
			delete(r.active, full)
			r.mu.Unlock()
			changed = true
			r.log.Warn("relay unavailable", "relay", full)
			continue
		}
		if err := r.reserve(ctx, &known[i]); err != nil {
			continue
		}
		r.mu.Lock()
		r.active[full] = &known[i]
		r.mu.Unlock()
		changed = true
		r.log.Info("relay recovered", "relay", full)
	}
	if changed {
		r.mu.Lock()
		r.known = known
		r.mu.Unlock()
		r.publish(ctx)
	}
}

// reservationNeedsRefresh reports whether the relay-v2 reservation is missing
// or close enough to expiry that it should be renewed now.
func reservationNeedsRefresh(res *circuit.Reservation, now time.Time) bool {
	if res == nil || res.Expiration.IsZero() {
		return true
	}
	return !now.Add(reservationRefreshBefore).Before(res.Expiration)
}

func (r *relayManager) publish(ctx context.Context) {
	active := r.Active()
	if len(active) == 0 {
		r.log.Error("all relays are down; retaining last center registration")
		return
	}
	r.mu.Lock()
	if sameStrings(active, r.registered) {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	if r.onChange == nil {
		return
	}
	if err := r.onChange(ctx, active); err != nil {
		r.log.Warn("center gateway re-registration failed", "err", err)
		return
	}
	r.mu.Lock()
	r.registered = append([]string(nil), active...)
	r.mu.Unlock()
	r.log.Info("gateway re-registered after relay change", "relays", len(active), "active", active)
}

func (r *relayManager) Active() []string {
	r.mu.Lock()
	out := make([]string, 0, len(r.active))
	for full := range r.active {
		out = append(out, full)
	}
	r.mu.Unlock()
	sort.Strings(out)
	return out
}

func (r *relayManager) discover(ctx context.Context) ([]relayEndpoint, error) {
	if len(r.cfg.Relay.Addrs) > 0 {
		return parseStaticRelays(r.cfg.Relay.Addrs, r.cfg.Relay.Region, r.cfg.Relay.MaxReservations)
	}
	relays, err := r.registry.ListRelays(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]relayEndpoint, 0, len(relays))
	for _, relay := range relays {
		if relay == nil || len(relay.GetPeerId()) == 0 || len(relay.GetAddrs()) == 0 {
			continue
		}
		if r.cfg.Relay.Region != "" && relay.GetRegion() != r.cfg.Relay.Region {
			continue
		}
		full, info, err := relayFullAddr(relay)
		if err != nil {
			r.log.Warn("skip invalid relay registration", "peer", peer.ID(relay.GetPeerId()).String(), "err", err)
			continue
		}
		out = append(out, relayEndpoint{full: full, info: info, region: relay.GetRegion()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].full < out[j].full })
	if max := r.cfg.Relay.MaxReservations; max > 0 && len(out) > max {
		out = out[:max]
	}
	if len(out) == 0 {
		return nil, errors.New("no relays available")
	}
	return out, nil
}

func (r *relayManager) reserve(ctx context.Context, ep *relayEndpoint) error {
	connectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := r.node.Host.Connect(connectCtx, ep.info); err != nil {
		return err
	}
	reserveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := circuit.Reserve(reserveCtx, r.node.Host, ep.info)
	if err != nil {
		_ = r.node.Host.Network().ClosePeer(ep.info.ID)
		return err
	}
	ep.reserved = res
	ep.connIDs = relayConnIDs(r.node, ep.info.ID)
	return nil
}

// relayConnIDs snapshots the live connections to a relay. A restart of the
// relay process invalidates its reservation table even if libp2p reconnects
// immediately, so the reservation must be tagged with the connection set it
// was created on.
func relayConnIDs(node *p2p.Node, id peer.ID) []string {
	conns := node.Host.Network().ConnsToPeer(id)
	out := make([]string, 0, len(conns))
	for _, conn := range conns {
		if conn != nil && !conn.IsClosed() {
			out = append(out, conn.ID())
		}
	}
	sort.Strings(out)
	return out
}

func reservationConnAlive(node *p2p.Node, ep *relayEndpoint) bool {
	if ep == nil || len(ep.connIDs) == 0 {
		return false
	}
	live := make(map[string]struct{})
	for _, conn := range node.Host.Network().ConnsToPeer(ep.info.ID) {
		if conn != nil && !conn.IsClosed() {
			live[conn.ID()] = struct{}{}
		}
	}
	for _, id := range ep.connIDs {
		if _, ok := live[id]; ok {
			return true
		}
	}
	return false
}

func relayPing(ctx context.Context, node *p2p.Node, info peer.AddrInfo) bool {
	if node.Host.Network().Connectedness(info.ID) != network.Connected {
		return false
	}
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	select {
	case result := <-node.Ping.Ping(pingCtx, info.ID):
		return result.Error == nil
	case <-pingCtx.Done():
		return false
	}
}

func parseStaticRelays(addrs []string, region string, max int) ([]relayEndpoint, error) {
	out := make([]relayEndpoint, 0, len(addrs))
	for _, raw := range addrs {
		ai, err := peer.AddrInfoFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("relay.addrs %q: %w", raw, err)
		}
		out = append(out, relayEndpoint{full: raw, info: *ai, region: region})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].full < out[j].full })
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out, nil
}

func relayFullAddr(relay *proto.Relay) (string, peer.AddrInfo, error) {
	pid := peer.ID(relay.GetPeerId())
	if pid == "" {
		return "", peer.AddrInfo{}, errors.New("missing peer id")
	}
	for _, raw := range relay.GetAddrs() {
		addr, err := ma.NewMultiaddr(raw)
		if err != nil {
			continue
		}
		if _, err := addr.ValueForProtocol(ma.P_P2P); err == nil {
			// Already has /p2p; trust the peer id from the record.
			ai, err := peer.AddrInfoFromP2pAddr(addr)
			if err == nil && ai.ID == pid {
				return addr.String(), *ai, nil
			}
			continue
		}
		full := addr.Encapsulate(ma.StringCast("/p2p/" + pid.String()))
		ai, err := peer.AddrInfoFromP2pAddr(full)
		if err != nil {
			continue
		}
		return full.String(), *ai, nil
	}
	return "", peer.AddrInfo{}, errors.New("no usable relay address")
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
