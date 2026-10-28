package overlayapi

import (
	"net/netip"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
)

func TestGatewayLeaseRenewExpireAndReRegister(t *testing.T) {
	clock := time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	controller := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return clock })
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	a := registerSite(t, controller, network, gwA, "site-a", nil, "192.168.1.0/24")
	oldVirtual := a.GetPrefixes()[0].GetVirtualPrefix()

	identity, tag := joinTestClient(t, controller, network, 7)
	if _, _, err := controller.ReplaceNetworkAccessGrants(network, []AccessGrantSpec{
		testAccessGrant("nas", "192.168.1.10/32", gwA.String()),
	}); err != nil {
		t.Fatalf("ReplaceNetworkAccessGrants: %v", err)
	}
	before, _ := controller.ListNetworkAccessGrants(network)
	wantBefore, err := overlay.MapAddr(
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix(oldVirtual),
	)
	if err != nil {
		t.Fatalf("MapAddr: %v", err)
	}
	if len(before) != 1 || !before[0].SiteOnline ||
		before[0].VirtualPrefix != netip.PrefixFrom(wantBefore, 32).String() {
		t.Fatalf("access grant before expiry = %+v", before)
	}
	clientBefore, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{SessionTag: tag})
	if oerr != nil {
		t.Fatalf("Sync before expiry: %v", oerr)
	}
	if len(clientBefore.GetAccessGrants()) != 1 || len(clientBefore.GetRoutes()) != 1 {
		t.Fatalf("client before expiry: targets=%+v routes=%+v", clientBefore.GetAccessGrants(), clientBefore.GetRoutes())
	}

	// GatewaySync renews the lease. A cutoff older than that sync must not
	// remove the site.
	clock = clock.Add(8 * time.Second)
	if _, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	}); oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	if expired := controller.ExpireGateways(clock.Add(-5 * time.Second)); len(expired) != 0 {
		t.Fatalf("renewed gateway expired: %+v", expired)
	}

	// Without another register/sync the site expires. One revision bump covers
	// the whole site-table change.
	clock = clock.Add(30 * time.Second)
	revision := controller.Revision()
	expired := controller.ExpireGateways(clock.Add(-10 * time.Second))
	if len(expired) != 1 || expired[0].NetworkUID != network || expired[0].PeerID != gwA {
		t.Fatalf("expired gateways = %+v", expired)
	}
	if got := controller.Revision(); got != revision+1 {
		t.Fatalf("revision after expiry = %d, want %d", got, revision+1)
	}
	if _, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	}); oerr == nil {
		t.Fatal("expired gateway still accepted sync")
	}

	// The access grant stays configured but unavailable; it is not re-homed to a
	// different site that happens to cover the same real prefix.
	after, _ := controller.ListNetworkAccessGrants(network)
	if len(after) != 1 || after[0].SiteOnline || after[0].RecommendedMode != "unavailable" ||
		after[0].VirtualPrefix != "" || after[0].UnavailableReason == "" {
		t.Fatalf("access grant after expiry = %+v", after)
	}
	clientAfter, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{SessionTag: tag})
	if oerr != nil {
		t.Fatalf("Sync after expiry: %v", oerr)
	}
	if len(clientAfter.GetRoutes()) != 0 || len(clientAfter.GetAccessGrants()) != 0 {
		t.Fatalf("client still saw expired site: routes=%+v targets=%+v",
			clientAfter.GetRoutes(), clientAfter.GetAccessGrants())
	}

	// Expiry released the virtual segment. A replacement site can allocate it.
	replacement := registerSite(t, controller, network, gwB, "site-b", nil, "192.168.1.0/24")
	if got := replacement.GetPrefixes()[0].GetVirtualPrefix(); got != oldVirtual {
		t.Fatalf("released virtual prefix = %s, want %s", got, oldVirtual)
	}
	after, _ = controller.ListNetworkAccessGrants(network)
	if after[0].SiteOnline || after[0].RecommendedMode != "unavailable" {
		t.Fatalf("access grant re-homed without its owner: %+v", after[0])
	}

	// Re-registration may allocate a different virtual prefix. The access grant,
	// client and gateway snapshots must all follow the new mapping.
	reregistered := registerSite(t, controller, network, gwA, "site-a", nil, "192.168.1.0/24")
	newVirtual := reregistered.GetPrefixes()[0].GetVirtualPrefix()
	if newVirtual == oldVirtual {
		t.Fatalf("re-registration reused %s despite the replacement site", oldVirtual)
	}
	wantAfter, err := overlay.MapAddr(
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix(newVirtual),
	)
	if err != nil {
		t.Fatalf("MapAddr after re-registration: %v", err)
	}
	wantTarget := netip.PrefixFrom(wantAfter, 32).String()
	after, _ = controller.ListNetworkAccessGrants(network)
	if !after[0].SiteOnline || after[0].UnavailableReason != "" ||
		after[0].VirtualPrefix != wantTarget {
		t.Fatalf("access grant after re-registration = %+v, want %s", after[0], wantTarget)
	}
	clientNew, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{SessionTag: tag})
	if oerr != nil {
		t.Fatalf("Sync after re-registration: %v", oerr)
	}
	if len(clientNew.GetRoutes()) != 2 || len(clientNew.GetAccessGrants()) != 1 {
		t.Fatalf("client after re-registration: routes=%+v targets=%+v",
			clientNew.GetRoutes(), clientNew.GetAccessGrants())
	}
	if got := clientNew.GetAccessGrants()[0].GetVirtualAddress(); got != wantAfter.String() {
		t.Fatalf("client access-grant address = %s, want %s", got, wantAfter)
	}
	syncA, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync after re-registration: %v", oerr)
	}
	if len(syncA.GetSites()) != 2 {
		t.Fatalf("site table after re-registration = %+v", syncA.GetSites())
	}
}

func TestExpireGatewaysBumpsRevisionOnce(t *testing.T) {
	clock := time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	controller := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return clock })
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	registerSite(t, controller, network, gwA, "a", nil, "192.168.1.0/24")
	registerSite(t, controller, network, gwB, "b", nil, "192.168.2.0/24")
	identity, tag := joinTestClient(t, controller, network, 7)

	clock = clock.Add(time.Minute)
	revision := controller.Revision()
	expired := controller.ExpireGateways(clock.Add(-10 * time.Second))
	if len(expired) != 2 {
		t.Fatalf("expired gateways = %+v", expired)
	}
	peers := map[peer.ID]bool{
		expired[0].PeerID: true,
		expired[1].PeerID: true,
	}
	if !peers[gwA] || !peers[gwB] {
		t.Fatalf("expired peers = %v", peers)
	}
	if got := controller.Revision(); got != revision+1 {
		t.Fatalf("revision after multi-site expiry = %d, want %d", got, revision+1)
	}
	if expired := controller.ExpireGateways(clock.Add(-10 * time.Second)); len(expired) != 0 {
		t.Fatalf("second sweep expired sites again: %+v", expired)
	}
	if got := controller.Revision(); got != revision+1 {
		t.Fatalf("empty sweep changed revision to %d", got)
	}
	sync, oerr := controller.Sync(identity, &protocol.OverlaySyncRequest{SessionTag: tag})
	if oerr != nil {
		t.Fatalf("Sync: %v", oerr)
	}
	if len(sync.GetRoutes()) != 0 || len(sync.GetGateways()) != 0 {
		t.Fatalf("client routes after expiry: %+v", sync.GetRoutes())
	}
}

func TestRestoreGivesGatewaysReconnectGrace(t *testing.T) {
	sourceClock := time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	source := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return sourceClock })
	network := uint64(100)
	gateway := snapshotPeerID(t)
	registerSite(t, source, network, gateway, "site", nil, "192.168.1.0/24")
	data, _, err := source.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	restoreClock := sourceClock.Add(24 * time.Hour)
	restored := newTestControllerWithClock(t, "10.240.0.0/16", nil, func() time.Time { return restoreClock })
	if err := restored.Restore(data); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if expired := restored.ExpireGateways(restoreClock.Add(-90 * time.Second)); len(expired) != 0 {
		t.Fatalf("restored gateway expired before reconnect: %+v", expired)
	}
	sync, oerr := restored.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync after restore: %v", oerr)
	}
	if len(sync.GetSites()) != 1 || sync.GetSites()[0].GetLastSeenUnix() != restoreClock.Unix() {
		t.Fatalf("restored site lease = %+v, want last_seen %d", sync.GetSites(), restoreClock.Unix())
	}

	restoreClock = restoreClock.Add(91 * time.Second)
	if expired := restored.ExpireGateways(restoreClock.Add(-90 * time.Second)); len(expired) != 1 {
		t.Fatalf("gateway did not expire after grace: %+v", expired)
	}
}
