package overlayapi

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
)

func registerSite(t *testing.T, controller *Controller, network uint64, gateway peer.ID, region string, caps []string, prefixes ...string) *protocol.OverlayGatewayRegisterResponse {
	t.Helper()
	resp, oerr := controller.RegisterGateway(gateway, &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(gateway),
		NetworkUid:     network,
		Region:         region,
		Addrs:          []string{"/ip4/127.0.0.1/udp/4001/quic-v1"},
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   prefixes,
		OverlayEnabled: true,
		ForwardMode:    "nat",
		Capabilities:   caps,
	})
	if oerr != nil {
		t.Fatalf("RegisterGateway(%s): %v", gateway, oerr)
	}
	return resp
}

func joinTestClient(t *testing.T, controller *Controller, network, userID uint64) Identity {
	t.Helper()
	identity := Identity{
		DeviceID: 42,
		UserID:   userID,
		PeerID:   snapshotPeerID(t),
		Networks: []uint64{network},
	}
	if _, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{network}}); oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	return identity
}

func siteForPeer(t *testing.T, sites []*protocol.OverlaySite, want peer.ID) *protocol.OverlaySite {
	t.Helper()
	for _, site := range sites {
		if peer.ID(site.GetPeerId()) == want {
			return site
		}
	}
	t.Fatalf("site %s missing from %+v", want, sites)
	return nil
}

func sitePrefixFor(t *testing.T, site *protocol.OverlaySite, real string) *protocol.OverlaySitePrefix {
	t.Helper()
	for _, prefix := range site.GetPrefixes() {
		if prefix.GetRealPrefix() == real {
			return prefix
		}
	}
	t.Fatalf("prefix %s missing from site %s", real, site.GetPeerId())
	return nil
}

func testTarget(name, real, owner string) TargetSpec {
	return TargetSpec{
		Name:           name,
		RealPrefix:     real,
		GatewayPeerID:  owner,
		AllowedUserIDs: []uint64{7},
		Permissions:    []TargetPermission{{Protocol: "tcp", Ports: "443"}},
		Enabled:        true,
	}
}

func hostOf(t *testing.T, prefix string) string {
	t.Helper()
	parsed, err := netip.ParsePrefix(prefix)
	if err != nil {
		t.Fatalf("parse prefix %q: %v", prefix, err)
	}
	return parsed.Addr().String()
}

func TestMultiGatewayRoutesAndSiteTable(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	gwC := snapshotPeerID(t)

	a := registerSite(t, controller, network, gwA, "shanghai",
		[]string{protocol.CapabilitySiteMeshV1, protocol.CapabilityTargetRealV1}, "192.168.1.0/24")
	b := registerSite(t, controller, network, gwB, "beijing",
		[]string{protocol.CapabilitySiteMeshV1}, "192.168.1.0/24")
	c := registerSite(t, controller, network, gwC, "shenzhen",
		nil, "192.168.2.0/24")
	virtuals := map[string]struct{}{
		a.GetPrefixes()[0].GetVirtualPrefix(): {},
		b.GetPrefixes()[0].GetVirtualPrefix(): {},
		c.GetPrefixes()[0].GetVirtualPrefix(): {},
	}
	if len(virtuals) != 3 {
		t.Fatalf("sites reused a virtual segment: a=%+v b=%+v c=%+v", a.Prefixes, b.Prefixes, c.Prefixes)
	}

	identity := joinTestClient(t, controller, network, 7)
	join, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{})
	if oerr != nil {
		t.Fatalf("Sync: %v", oerr)
	}
	if len(join.Routes) != 3 || len(join.Gateways) != 3 {
		t.Fatalf("routes=%d gateways=%d, want 3/3", len(join.Routes), len(join.Gateways))
	}
	routePeers := make(map[peer.ID]string)
	for _, route := range join.Routes {
		if len(route.GetCandidates()) != 1 {
			t.Fatalf("route %s has candidates %+v", route.GetVirtualPrefix(), route.GetCandidates())
		}
		routePeers[peer.ID(route.Candidates[0].GetPeerId())] = route.GetVirtualPrefix()
	}
	wantRoute := map[peer.ID]string{
		gwA: a.GetPrefixes()[0].GetVirtualPrefix(),
		gwB: b.GetPrefixes()[0].GetVirtualPrefix(),
		gwC: c.GetPrefixes()[0].GetVirtualPrefix(),
	}
	for gw, virtual := range wantRoute {
		if routePeers[gw] != virtual {
			t.Fatalf("route for %s = %q, want %q (all %+v)", gw, routePeers[gw], virtual, routePeers)
		}
	}
	for _, endpoint := range join.Gateways {
		switch peer.ID(endpoint.GetPeerId()) {
		case gwA:
			if !slices.Contains(endpoint.GetCapabilities(), protocol.CapabilityTargetRealV1) {
				t.Fatalf("gateway A endpoint lacks capabilities: %+v", endpoint)
			}
		case gwB:
			if !slices.Equal(endpoint.GetCapabilities(), []string{protocol.CapabilitySiteMeshV1}) {
				t.Fatalf("gateway B capabilities = %v", endpoint.GetCapabilities())
			}
		case gwC:
			if len(endpoint.GetCapabilities()) != 0 {
				t.Fatalf("gateway C capabilities = %v", endpoint.GetCapabilities())
			}
		}
	}

	syncA, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync A: %v", oerr)
	}
	if len(syncA.GetPrefixes()) != 1 || syncA.GetPrefixes()[0].GetVirtualPrefix() != a.GetPrefixes()[0].GetVirtualPrefix() {
		t.Fatalf("sync A prefixes = %+v", syncA.GetPrefixes())
	}
	if len(syncA.GetSites()) != 3 {
		t.Fatalf("sync A sites = %+v", syncA.GetSites())
	}
	siteA := siteForPeer(t, syncA.GetSites(), gwA)
	siteB := siteForPeer(t, syncA.GetSites(), gwB)
	siteC := siteForPeer(t, syncA.GetSites(), gwC)
	prefixA := sitePrefixFor(t, siteA, "192.168.1.0/24")
	prefixB := sitePrefixFor(t, siteB, "192.168.1.0/24")
	prefixC := sitePrefixFor(t, siteC, "192.168.2.0/24")
	if prefixA.GetMode() != siteModeVirtual || prefixB.GetMode() != siteModeVirtual {
		t.Fatalf("conflicting prefixes must be virtual: a=%+v b=%+v", prefixA, prefixB)
	}
	if prefixA.GetConflictGroup() == "" || prefixA.GetConflictGroup() != prefixB.GetConflictGroup() {
		t.Fatalf("conflict groups = %q / %q", prefixA.GetConflictGroup(), prefixB.GetConflictGroup())
	}
	if prefixC.GetMode() != siteModeReal || prefixC.GetConflictGroup() != "" {
		t.Fatalf("disjoint prefix = %+v", prefixC)
	}
	if !slices.Contains(siteA.GetCapabilities(), protocol.CapabilityTargetRealV1) ||
		!slices.Contains(siteB.GetCapabilities(), protocol.CapabilitySiteMeshV1) {
		t.Fatalf("site capabilities = a=%v b=%v", siteA.GetCapabilities(), siteB.GetCapabilities())
	}
	if len(syncA.Targets) != 0 {
		t.Fatalf("sync A targets = %+v", syncA.Targets)
	}

	// Re-registration with a reordered capability list and identical data is
	// idempotent and must not change the revision.
	revision := controller.Revision()
	registerSite(t, controller, network, gwA, "shanghai",
		[]string{protocol.CapabilityTargetRealV1, protocol.CapabilitySiteMeshV1}, "192.168.1.0/24")
	if got := controller.Revision(); got != revision {
		t.Fatalf("idempotent re-registration revision = %d, want %d", got, revision)
	}

	registerSite(t, controller, network, gwB, "beijing-2",
		[]string{protocol.CapabilitySiteMeshV1}, "192.168.1.0/24")
	if got := controller.Revision(); got == revision {
		t.Fatal("metadata change did not bump the revision")
	}
	syncA, oerr = controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync A after update: %v", oerr)
	}
	if got := siteForPeer(t, syncA.GetSites(), gwB).GetRegion(); got != "beijing-2" {
		t.Fatalf("site B region = %q", got)
	}
}

func TestCapabilityChangeAndConflictLifecycle(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	network := uint64(101)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	capsReal := []string{protocol.CapabilitySiteMeshV1}
	capsVirtual := []string{protocol.CapabilitySiteMeshV1, protocol.CapabilitySiteMeshVirtualV1}

	a := registerSite(t, controller, network, gwA, "a", capsReal, "192.168.1.0/24")
	b := registerSite(t, controller, network, gwB, "b", capsReal, "192.168.1.0/24")
	virtualA := a.GetPrefixes()[0].GetVirtualPrefix()
	virtualB := b.GetPrefixes()[0].GetVirtualPrefix()
	if virtualA == virtualB {
		t.Fatalf("conflicting sites reused virtual prefix %s", virtualA)
	}

	syncA := func() *protocol.OverlayGatewaySyncResponse {
		t.Helper()
		resp, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
			PeerId: []byte(gwA), NetworkUid: network,
		})
		if oerr != nil {
			t.Fatalf("GatewaySync A: %v", oerr)
		}
		return resp
	}
	prefixA := sitePrefixFor(t, siteForPeer(t, syncA().GetSites(), gwA), "192.168.1.0/24")
	prefixB := sitePrefixFor(t, siteForPeer(t, syncA().GetSites(), gwB), "192.168.1.0/24")
	if prefixA.GetMode() != siteModeVirtual || prefixB.GetMode() != siteModeVirtual ||
		prefixA.GetConflictGroup() == "" || prefixA.GetConflictGroup() != prefixB.GetConflictGroup() {
		t.Fatalf("conflict prefixes = a=%+v b=%+v", prefixA, prefixB)
	}

	revision := controller.Revision()
	registerSite(t, controller, network, gwB, "b", capsVirtual, "192.168.1.0/24")
	if got := controller.Revision(); got == revision {
		t.Fatal("capability change did not bump the revision")
	}
	siteB := siteForPeer(t, syncA().GetSites(), gwB)
	if !slices.Contains(siteB.GetCapabilities(), protocol.CapabilitySiteMeshVirtualV1) {
		t.Fatalf("site B capabilities = %v", siteB.GetCapabilities())
	}
	prefixB = sitePrefixFor(t, siteB, "192.168.1.0/24")
	if prefixB.GetMode() != siteModeVirtual || prefixB.GetConflictGroup() != prefixA.GetConflictGroup() {
		t.Fatalf("conflict mode changed after capability update: %+v", prefixB)
	}

	revision = controller.Revision()
	registerSite(t, controller, network, gwB, "b", capsVirtual, "192.168.1.0/24")
	if got := controller.Revision(); got != revision {
		t.Fatalf("idempotent capability re-registration revision = %d, want %d", got, revision)
	}

	revision = controller.Revision()
	if !controller.RemoveGateway(network, gwB.String()) {
		t.Fatal("RemoveGateway B failed")
	}
	if got := controller.Revision(); got == revision {
		t.Fatal("gateway removal did not bump the revision")
	}
	sync := syncA()
	if len(sync.GetSites()) != 1 {
		t.Fatalf("sites after removal = %+v", sync.GetSites())
	}
	prefixA = sitePrefixFor(t, siteForPeer(t, sync.GetSites(), gwA), "192.168.1.0/24")
	if prefixA.GetMode() != siteModeReal || prefixA.GetConflictGroup() != "" {
		t.Fatalf("site A did not return to real mode: %+v", prefixA)
	}

	revision = controller.Revision()
	b = registerSite(t, controller, network, gwB, "b", capsVirtual, "192.168.1.0/24")
	if got := controller.Revision(); got == revision {
		t.Fatal("re-registering the conflicting site did not bump the revision")
	}
	if virtualB = b.GetPrefixes()[0].GetVirtualPrefix(); virtualA == virtualB {
		t.Fatalf("re-registered site reused virtual prefix %s", virtualA)
	}
	sync = syncA()
	prefixA = sitePrefixFor(t, siteForPeer(t, sync.GetSites(), gwA), "192.168.1.0/24")
	prefixB = sitePrefixFor(t, siteForPeer(t, sync.GetSites(), gwB), "192.168.1.0/24")
	if prefixA.GetMode() != siteModeVirtual || prefixB.GetMode() != siteModeVirtual ||
		prefixB.GetConflictGroup() != prefixA.GetConflictGroup() || prefixA.GetConflictGroup() == "" {
		t.Fatalf("recomputed conflict = a=%+v b=%+v", prefixA, prefixB)
	}
}

func TestRemoveGatewayKeepsOtherSites(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	gwC := snapshotPeerID(t)
	registerSite(t, controller, network, gwA, "a", nil, "192.168.1.0/24")
	registerSite(t, controller, network, gwB, "b", nil, "192.168.2.0/24")
	registerSite(t, controller, network, gwC, "c", nil, "192.168.3.0/24")
	identity := joinTestClient(t, controller, network, 7)

	if !controller.RemoveGateway(network, gwB.String()) {
		t.Fatal("RemoveGateway B = false")
	}
	if controller.RemoveGateway(network, gwB.String()) {
		t.Fatal("RemoveGateway B twice = true")
	}
	if _, oerr := controller.GatewaySync(gwB, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwB), NetworkUid: network,
	}); oerr == nil {
		t.Fatal("removed gateway still syncs")
	}
	syncA, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync A: %v", oerr)
	}
	if len(syncA.GetSites()) != 2 {
		t.Fatalf("sites after removal = %+v", syncA.GetSites())
	}
	for _, site := range syncA.GetSites() {
		if peer.ID(site.GetPeerId()) == gwB {
			t.Fatal("removed site still present")
		}
	}
	sync, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{})
	if oerr != nil {
		t.Fatalf("Sync: %v", oerr)
	}
	if len(sync.GetRoutes()) != 2 || len(sync.GetGateways()) != 2 {
		t.Fatalf("routes/gateways after removal = %d/%d", len(sync.GetRoutes()), len(sync.GetGateways()))
	}
	if len(sync.GetTargets()) != 0 {
		t.Fatalf("unexpected targets: %+v", sync.GetTargets())
	}
}

func TestMultiGatewayTargetOwnershipAndConflict(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	registerSite(t, controller, network, gwA, "site-a", nil, "192.168.1.0/24")
	registerSite(t, controller, network, gwB, "site-b", nil, "192.168.1.0/24")
	identity := joinTestClient(t, controller, network, 7)

	views, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("a-nas", "192.168.1.10/32", gwA.String()),
		testTarget("b-nas", "192.168.1.10/32", gwB.String()),
	})
	if err != nil {
		t.Fatalf("ReplaceNetworkTargets: %v", err)
	}
	if len(views) != 2 {
		t.Fatalf("views = %+v", views)
	}
	if views[0].GatewayPeerID != gwA.String() || views[1].GatewayPeerID != gwB.String() {
		t.Fatalf("target owners = %q/%q", views[0].GatewayPeerID, views[1].GatewayPeerID)
	}
	if !views[0].Conflict || !views[1].Conflict || views[0].ConflictGroup != views[1].ConflictGroup {
		t.Fatalf("target conflicts = %+v / %+v", views[0], views[1])
	}
	if views[0].VirtualPrefix == views[1].VirtualPrefix {
		t.Fatalf("conflicting targets reused virtual %s", views[0].VirtualPrefix)
	}
	for _, view := range views {
		if !view.SiteOnline || view.RecommendedMode != siteModeVirtual ||
			view.RecommendedAddress != hostOf(t, view.VirtualPrefix) {
			t.Fatalf("target view = %+v", view)
		}
	}

	syncA, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync A: %v", oerr)
	}
	if len(syncA.GetTargets()) != 1 || syncA.GetTargets()[0].GetRealAddress() != "192.168.1.10" {
		t.Fatalf("sync A targets = %+v", syncA.GetTargets())
	}
	if syncA.GetTargets()[0].GetVirtualAddress() != hostOf(t, views[0].VirtualPrefix) {
		t.Fatalf("sync A target virtual = %s, want %s",
			syncA.GetTargets()[0].GetVirtualAddress(), views[0].VirtualPrefix)
	}
	if len(syncA.GetAcl()) != 1 || syncA.GetAcl()[0].GetDestPrefix() != views[0].VirtualPrefix {
		t.Fatalf("sync A ACL = %+v", syncA.GetAcl())
	}
	syncB, oerr := controller.GatewaySync(gwB, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwB), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync B: %v", oerr)
	}
	if len(syncB.GetAcl()) != 1 || syncB.GetAcl()[0].GetDestPrefix() != views[1].VirtualPrefix {
		t.Fatalf("sync B ACL = %+v", syncB.GetAcl())
	}
	if len(syncB.GetTargets()) != 1 || syncB.GetTargets()[0].GetVirtualAddress() != hostOf(t, views[1].VirtualPrefix) {
		t.Fatalf("sync B targets = %+v", syncB.GetTargets())
	}

	client, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{})
	if oerr != nil {
		t.Fatalf("Sync client: %v", oerr)
	}
	if len(client.GetTargets()) != 2 {
		t.Fatalf("client targets = %+v", client.GetTargets())
	}
	for _, target := range client.GetTargets() {
		if !target.GetConflict() || target.GetAccessMode() != siteModeVirtual ||
			target.GetRealAddress() != "192.168.1.10" || target.GetVirtualAddress() == "" {
			t.Fatalf("client target = %+v", target)
		}
	}
	if client.GetTargets()[0].GetVirtualAddress() == client.GetTargets()[1].GetVirtualAddress() {
		t.Fatal("client targets share a virtual address")
	}

	// An omitted owner is ambiguous when both sites cover the address.
	if _, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("ambiguous", "192.168.1.10/32", ""),
	}); !errors.Is(err, ErrTargetGatewayAmbiguous) {
		t.Fatalf("ambiguous owner err = %v", err)
	}
	if _, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("dup", "192.168.1.10/32", gwA.String()),
		testTarget("dup", "192.168.1.10/32", gwA.String()),
	}); err == nil {
		t.Fatal("duplicate target within one site accepted")
	}
	if _, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("mismatch", "192.168.1.10/32", snapshotPeerID(t).String()),
	}); !errors.Is(err, ErrTargetGatewayNotFound) {
		t.Fatalf("unknown owner err = %v", err)
	}
	other := snapshotPeerID(t)
	registerSite(t, controller, network, other, "other", nil, "192.168.9.0/24")
	if _, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("mismatch", "192.168.1.10/32", other.String()),
	}); !errors.Is(err, ErrTargetGatewayMismatch) {
		t.Fatalf("mismatched owner err = %v", err)
	}
	current, _ := controller.ListNetworkTargets(network)
	if len(current) != 2 || current[0].Name != "a-nas" {
		t.Fatalf("failed replacement mutated targets: %+v", current)
	}

	// Removing the owner site keeps the target configured but unavailable.
	if !controller.RemoveGateway(network, gwB.String()) {
		t.Fatal("RemoveGateway B = false")
	}
	current, _ = controller.ListNetworkTargets(network)
	if len(current) != 2 {
		t.Fatalf("targets after site removal = %+v", current)
	}
	if current[1].SiteOnline || current[1].RecommendedMode != "unavailable" ||
		current[1].UnavailableReason == "" {
		t.Fatalf("orphaned target = %+v", current[1])
	}
	if current[0].Conflict {
		t.Fatalf("single available target still marked conflict: %+v", current[0])
	}
	client, oerr = controller.Sync(identity, &protocol.OverlaySyncRequest{})
	if oerr != nil {
		t.Fatalf("Sync after removal: %v", oerr)
	}
	if len(client.GetTargets()) != 1 || client.GetTargets()[0].GetConflict() {
		t.Fatalf("client targets after removal = %+v", client.GetTargets())
	}

	// Re-registering the site restores the mapping and the conflict.
	registerSite(t, controller, network, gwB, "site-b", nil, "192.168.1.0/24")
	current, _ = controller.ListNetworkTargets(network)
	if !current[1].SiteOnline || current[1].RecommendedMode != siteModeVirtual ||
		!current[1].Conflict || current[1].VirtualPrefix == "" {
		t.Fatalf("target after site re-registration = %+v", current[1])
	}
}

func TestTargetRealAccessViewsAndACL(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	registerSite(t, controller, network, gwA, "site-a",
		[]string{protocol.CapabilityTargetRealV1}, "192.168.1.0/24")
	registerSite(t, controller, network, gwB, "site-b",
		[]string{protocol.CapabilityTargetRealV1}, "192.168.1.0/24")
	identity := joinTestClient(t, controller, network, 7)
	if _, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("a-nas", "192.168.1.10/32", gwA.String()),
		testTarget("b-nas", "192.168.1.10/32", gwB.String()),
		testTarget("a-db", "192.168.1.20/32", gwA.String()),
		testTarget("b-db", "192.168.1.30/32", gwB.String()),
	}); err != nil {
		t.Fatalf("ReplaceNetworkTargets: %v", err)
	}

	client, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{})
	if oerr != nil {
		t.Fatalf("Sync: %v", oerr)
	}
	if len(client.GetTargets()) != 4 {
		t.Fatalf("client targets = %+v", client.GetTargets())
	}
	for _, target := range client.GetTargets() {
		if target.GetRealAddress() != "192.168.1.10" {
			if target.GetAccessMode() != siteModeReal ||
				target.GetAccessAddress() != target.GetRealAddress() || target.GetConflict() {
				t.Fatalf("unique target = %+v", target)
			}
			continue
		}
		// Different sites may share a real /32; the device cannot install both
		// as one real route, so both targets fall back to virtual.
		if target.GetAccessMode() != siteModeVirtual ||
			target.GetAccessAddress() != target.GetVirtualAddress() || !target.GetConflict() {
			t.Fatalf("conflicting target = %+v", target)
		}
	}

	aclForSite := func(gw peer.ID) map[string]bool {
		sync, oerr := controller.GatewaySync(gw, &protocol.OverlayGatewaySyncRequest{
			PeerId: []byte(gw), NetworkUid: network,
		})
		if oerr != nil {
			t.Fatalf("GatewaySync(%s): %v", gw, oerr)
		}
		dests := make(map[string]bool)
		for _, rule := range sync.GetAcl() {
			dests[rule.GetDestPrefix()] = true
		}
		return dests
	}
	aDests := aclForSite(gwA)
	bDests := aclForSite(gwB)
	for _, want := range []string{
		"192.168.1.10/32", "192.168.1.20/32",
	} {
		if !aDests[want] {
			t.Fatalf("site A ACL missing %s: %v", want, aDests)
		}
	}
	for _, want := range []string{
		"192.168.1.10/32", "192.168.1.30/32",
	} {
		if !bDests[want] {
			t.Fatalf("site B ACL missing %s: %v", want, bDests)
		}
	}
	if aDests["192.168.1.30/32"] || bDests["192.168.1.20/32"] {
		t.Fatalf("ACL leaked a target owned by another site: %v / %v", aDests, bDests)
	}
	if len(aDests) != 4 || len(bDests) != 4 {
		t.Fatalf("ACL destination counts = %d/%d, want 4/4: %v / %v", len(aDests), len(bDests), aDests, bDests)
	}

	// The emergency switch forces both recommendations and ACLs to virtual.
	controller.targetReal = false
	views, _ := controller.ListNetworkTargets(network)
	for _, view := range views {
		if view.RecommendedMode != siteModeVirtual ||
			view.RecommendedAddress != hostOf(t, view.VirtualPrefix) {
			t.Fatalf("target view with real access disabled = %+v", view)
		}
	}
	client, oerr = controller.Sync(identity, &protocol.OverlaySyncRequest{})
	if oerr != nil {
		t.Fatalf("Sync with real access disabled: %v", oerr)
	}
	for _, target := range client.GetTargets() {
		if target.GetAccessMode() != siteModeVirtual ||
			target.GetAccessAddress() != target.GetVirtualAddress() {
			t.Fatalf("client target with real access disabled = %+v", target)
		}
	}
	for _, dests := range []map[string]bool{aclForSite(gwA), aclForSite(gwB)} {
		if len(dests) != 2 {
			t.Fatalf("virtual-only ACL = %v", dests)
		}
	}
}

func TestTargetVirtualAddressUsesOwnerMapping(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	network := uint64(100)
	gwA := snapshotPeerID(t)
	registered := registerSite(t, controller, network, gwA, "a", nil, "192.168.1.0/24")
	views, _, err := controller.ReplaceNetworkTargets(network, []TargetSpec{
		testTarget("nas", "192.168.1.20/32", gwA.String()),
	})
	if err != nil {
		t.Fatalf("ReplaceNetworkTargets: %v", err)
	}
	real := netip.MustParseAddr("192.168.1.20")
	realPrefix := netip.MustParsePrefix("192.168.1.0/24")
	virtualPrefix := netip.MustParsePrefix(registered.GetPrefixes()[0].GetVirtualPrefix())
	mapped, err := overlay.MapAddr(real, realPrefix, virtualPrefix)
	if err != nil {
		t.Fatalf("map address: %v", err)
	}
	// Without target-real-v1 the owner can only serve the virtual address.
	if views[0].RecommendedMode != siteModeVirtual ||
		views[0].RecommendedAddress != mapped.String() ||
		views[0].VirtualPrefix != netip.PrefixFrom(mapped, 32).String() {
		t.Fatalf("target mapping without capability = %+v, mapped %s", views[0], mapped)
	}
	if views[0].Region != "a" || !views[0].SiteOnline || views[0].Conflict {
		t.Fatalf("target view = %+v", views[0])
	}

	// Advertising the capability switches the recommendation to the real host.
	registerSite(t, controller, network, gwA, "a",
		[]string{protocol.CapabilityTargetRealV1}, "192.168.1.0/24")
	views, _ = controller.ListNetworkTargets(network)
	if views[0].RecommendedMode != siteModeReal ||
		views[0].RecommendedAddress != "192.168.1.20" ||
		views[0].VirtualPrefix != netip.PrefixFrom(mapped, 32).String() {
		t.Fatalf("target mapping with capability = %+v, mapped %s", views[0], mapped)
	}
}
