package gateway

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	protobuf "google.golang.org/protobuf/proto"

	"github.com/libp2p/go-libp2p/core/crypto"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
	"github.com/lanmusec/teleporter/shared/version"
)

func (g *Gateway) registerNode(ctx context.Context, relays []string) error {
	resp, err := g.registry.Register(ctx, regclient.Params{
		EnrollToken: g.cfg.EnrollToken,
		RelayAddrs:  append([]string(nil), relays...),
		Version:     version.Version,
	})
	if err != nil {
		return err
	}
	uid := resp.GetNetworkUid()
	if uid == 0 {
		return errors.New("registry returned an empty network_uid")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.networkUID != 0 && g.networkUID != uid {
		return fmt.Errorf("registry network changed from %d to %d", g.networkUID, uid)
	}
	g.networkUID = uid
	g.network = resp.GetNetwork()
	return nil
}

func (g *Gateway) registerNodeInitial(ctx context.Context, relays []string) error {
	for {
		err := g.registerNode(ctx, relays)
		if err == nil {
			return nil
		}
		if fatalRegistryError(err) {
			return err
		}
		g.log.Warn("tcenter registry registration failed", "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func fatalRegistryError(err error) bool {
	var re *regclient.RegistryError
	if !errors.As(err, &re) {
		return false
	}
	switch re.Code {
	case "not_enrolled", "token_invalid", "token_expired", "token_exhausted", "network_not_found":
		return true
	}
	return false
}

func (g *Gateway) registerOverlay(ctx context.Context, relays []string) ([]*proto.OverlayPrefixMapping, error) {
	uid := g.NetworkUID()
	if uid == 0 {
		return nil, errors.New("registry enrollment is required before gateway registration")
	}
	realPrefixes, err := g.cfg.ParsedRealPrefixes()
	if err != nil {
		return nil, err
	}
	realStrings := make([]string, len(realPrefixes))
	for i, p := range realPrefixes {
		realStrings[i] = p.String()
	}
	req := &proto.OverlayGatewayRegisterRequest{
		PeerId:         []byte(g.node.Host.ID()),
		NetworkUid:     uid,
		Region:         g.cfg.Region,
		Addrs:          p2p.AddrStrings(g.node.Host.Addrs()),
		RelayAddrs:     append([]string(nil), relays...),
		RealPrefixes:   realStrings,
		OverlayEnabled: true,
		ForwardMode:    "nat",
		Capabilities:   g.capabilities(),
	}
	resp, err := g.overlay.GatewayRegister(ctx, req)
	if err != nil {
		return nil, err
	}
	mappings := resp.GetPrefixes()
	if len(mappings) == 0 {
		return nil, errors.New("center returned no overlay prefix mappings")
	}
	reals, virtuals, err := parseMappings(mappings)
	if err != nil {
		return nil, err
	}
	if len(reals) == 0 || len(virtuals) == 0 {
		return nil, errors.New("center returned empty overlay prefix mappings")
	}
	centerKey := resp.GetCenterPublicKey()
	if len(centerKey) == 0 {
		return nil, errors.New("center returned no session authorization public key")
	}
	centerPub, err := crypto.UnmarshalPublicKey(centerKey)
	if err != nil || centerPub.Type() != crypto.Ed25519 {
		return nil, errors.New("center session authorization key is not Ed25519")
	}
	g.mu.Lock()
	g.centerPub = centerPub
	g.mappings = cloneMappings(mappings)
	g.mu.Unlock()
	if g.sessions != nil {
		g.sessions.SetCenterPublicKey(centerPub)
	}
	g.saveState()
	g.log.Info("overlay gateway registered", "network_uid", uid, "relays", len(relays), "prefixes", len(mappings))
	return mappings, nil
}

func (g *Gateway) centerPublicKey() crypto.PubKey {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.centerPub
}

func (g *Gateway) onRelayChange(ctx context.Context, relays []string) error {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	mappings, err := g.registerOverlay(ctx, relays)
	if err != nil {
		return err
	}
	// A relay change bumps the center revision. Pull the fresh client/access grant/ACL
	// snapshot immediately instead of waiting for the long-poll to expire.
	revision := g.policyRevision()
	return g.applySnapshot(ctx, mappings, g.currentClients(), g.currentAccessGrants(), g.currentACL(), g.currentSites(), revision)
}

func (g *Gateway) capabilities() []string {
	caps := []string{proto.CapabilityAccessGrantRealV1}
	if g.cfg.SiteMesh.Enabled {
		caps = append(caps, proto.CapabilitySiteMeshV1)
		if g.siteMeshVirtual {
			caps = append(caps, proto.CapabilitySiteMeshVirtualV1)
		}
	}
	return caps
}

// currentClients/currentAccessGrants/currentACL/currentSites are populated by
// syncOnce; they let relay changes reapply the last known policy without a
// center round trip.
func (g *Gateway) currentClients() []*proto.OverlayClientBinding {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]*proto.OverlayClientBinding, 0, len(g.lastClients))
	for _, c := range g.lastClients {
		if c != nil {
			out = append(out, c)
		}
	}
	return out
}

func (g *Gateway) currentSites() []*proto.OverlaySite {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return cloneSites(g.lastSites)
}

func (g *Gateway) currentAccessGrants() []*proto.OverlayGatewayAccessGrant {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]*proto.OverlayGatewayAccessGrant, 0, len(g.lastAccessGrants))
	for _, t := range g.lastAccessGrants {
		if t != nil {
			out = append(out, t)
		}
	}
	return out
}

func (g *Gateway) currentACL() []*proto.OverlayAclRule {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]*proto.OverlayAclRule, 0, len(g.lastACL))
	for _, r := range g.lastACL {
		if r != nil {
			out = append(out, r)
		}
	}
	return out
}

func (g *Gateway) syncOnce(ctx context.Context, since uint64, wait uint32) error {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	uid := g.NetworkUID()
	if uid == 0 {
		return errors.New("network is not registered")
	}
	resp, err := g.overlay.GatewaySync(ctx, &proto.OverlayGatewaySyncRequest{
		PeerId:        []byte(g.node.Host.ID()),
		NetworkUid:    uid,
		SinceRevision: since,
		WaitSec:       wait,
	})
	if err != nil {
		g.metrics.syncErrors.Inc()
		return err
	}
	applyStart := time.Now()
	applyErr := g.applySnapshot(ctx, resp.GetPrefixes(), resp.GetClients(), resp.GetAccessGrants(), resp.GetAcl(), resp.GetSites(), resp.GetPolicyRevision())
	g.metrics.syncApplyDuration.Observe(time.Since(applyStart).Seconds())
	if applyErr != nil {
		g.metrics.syncErrors.Inc()
		return applyErr
	}
	g.mu.Lock()
	g.revision = resp.GetPolicyRevision()
	g.lastClients = cloneBindings(resp.GetClients())
	g.lastAccessGrants = cloneAccessGrants(resp.GetAccessGrants())
	g.lastACL = cloneACL(resp.GetAcl())
	g.lastSync = time.Now().UTC()
	g.mu.Unlock()
	g.metrics.syncTotal.Inc()
	g.metrics.revision.Set(float64(resp.GetPolicyRevision()))
	g.metrics.relays.Set(float64(len(g.relays.Active())))
	g.ready.Store(true)
	g.metrics.setReady(true)
	g.saveState()
	g.log.Debug("gateway policy applied",
		"revision", resp.GetPolicyRevision(),
		"clients", len(resp.GetClients()),
		"access_grants", len(resp.GetAccessGrants()),
		"acl", len(resp.GetAcl()),
		"sites", len(resp.GetSites()),
		"sessions", g.sessions.Count())
	return nil
}

func (g *Gateway) recoverRegistration(ctx context.Context) error {
	active := g.relays.Active()
	if len(active) == 0 {
		return errors.New("no active relays")
	}
	if err := g.registerNodeInitial(ctx, active); err != nil {
		return err
	}
	_, err := g.registerOverlay(ctx, active)
	return err
}

func (g *Gateway) saveState() {
	g.mu.RLock()
	st := cachedState{
		PeerID:         g.node.Host.ID().String(),
		NetworkUID:     g.networkUID,
		Network:        g.network,
		Region:         g.cfg.Region,
		RealPrefixes:   append([]string(nil), g.cfg.RealPrefixes...),
		Mappings:       mappingStrings(g.mappings),
		AccessGrants:   accessGrantStrings(g.lastAccessGrants),
		Relays:         g.relays.Active(),
		Capabilities:   g.capabilities(),
		SiteMesh:       g.cfg.SiteMesh.Enabled,
		PolicyRevision: g.revision,
	}
	g.mu.RUnlock()
	st.Sites = siteStrings(g.sites.Snapshot())
	if err := saveStateCache(g.cfg.StateCache, st); err != nil {
		g.log.Warn("save state cache failed", "err", err)
	}
}

func siteStrings(in []siteStatus) []string {
	out := make([]string, 0, len(in))
	for _, site := range in {
		state := "disconnected"
		if site.Connected {
			state = "connected"
		}
		out = append(out, fmt.Sprintf("%s (%s) %v %s", site.PeerID, site.Region, site.RealPrefixes, state))
	}
	sort.Strings(out)
	return out
}

func cloneSites(in []*proto.OverlaySite) []*proto.OverlaySite {
	out := make([]*proto.OverlaySite, 0, len(in))
	for _, site := range in {
		if site == nil {
			continue
		}
		clone := &proto.OverlaySite{
			PeerId:       append([]byte(nil), site.GetPeerId()...),
			Region:       site.GetRegion(),
			RelayAddrs:   append([]string(nil), site.GetRelayAddrs()...),
			LastSeenUnix: site.GetLastSeenUnix(),
			Capabilities: append([]string(nil), site.GetCapabilities()...),
		}
		for _, prefix := range site.GetPrefixes() {
			if prefix == nil {
				continue
			}
			clone.Prefixes = append(clone.Prefixes, &proto.OverlaySitePrefix{
				RealPrefix:    prefix.GetRealPrefix(),
				VirtualPrefix: prefix.GetVirtualPrefix(),
				Mode:          prefix.GetMode(),
				ConflictGroup: prefix.GetConflictGroup(),
			})
		}
		out = append(out, clone)
	}
	return out
}

func cloneBindings(in []*proto.OverlayClientBinding) []*proto.OverlayClientBinding {
	out := make([]*proto.OverlayClientBinding, 0, len(in))
	for _, c := range in {
		if c == nil {
			continue
		}
		out = append(out, &proto.OverlayClientBinding{
			DeviceId:     c.GetDeviceId(),
			PeerId:       append([]byte(nil), c.GetPeerId()...),
			Networks:     append([]uint64(nil), c.GetNetworks()...),
			VirtualIp:    c.GetVirtualIp(),
			LastSeenUnix: c.GetLastSeenUnix(),
		})
	}
	return out
}

func cloneAccessGrants(in []*proto.OverlayGatewayAccessGrant) []*proto.OverlayGatewayAccessGrant {
	out := make([]*proto.OverlayGatewayAccessGrant, 0, len(in))
	for _, t := range in {
		if t == nil {
			continue
		}
		out = append(out, &proto.OverlayGatewayAccessGrant{
			Id:             t.GetId(),
			RealAddress:    t.GetRealAddress(),
			VirtualAddress: t.GetVirtualAddress(),
			Enabled:        t.GetEnabled(),
		})
	}
	return out
}

func cloneACL(in []*proto.OverlayAclRule) []*proto.OverlayAclRule {
	out := make([]*proto.OverlayAclRule, 0, len(in))
	for _, r := range in {
		if r == nil {
			continue
		}
		out = append(out, protobuf.Clone(r).(*proto.OverlayAclRule))
	}
	return out
}
