package overlayapi

import (
	"encoding/json"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	protocol "github.com/lanmusec/teleporter/proto"
)

func TestMultiSiteSnapshotRestoreRoundTrip(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	network := uint64(100)
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	gwC := snapshotPeerID(t)
	registerSite(t, controller, network, gwA, "site-a",
		[]string{protocol.CapabilitySiteMeshV1, protocol.CapabilityAccessGrantRealV1}, "192.168.1.0/24")
	registerSite(t, controller, network, gwB, "site-b",
		[]string{protocol.CapabilitySiteMeshV1}, "192.168.1.0/24")
	registerSite(t, controller, network, gwC, "site-c", nil, "192.168.2.0/24")
	identity, tag := joinTestClient(t, controller, network, 7)
	if _, _, err := controller.ReplaceNetworkAccessGrants(network, []AccessGrantSpec{
		testAccessGrant("a-nas", "192.168.1.10/32", gwA.String()),
		testAccessGrant("b-nas", "192.168.1.10/32", gwB.String()),
	}); err != nil {
		t.Fatalf("ReplaceNetworkAccessGrants: %v", err)
	}
	before, revision := controller.ListNetworkAccessGrants(network)

	data, snapshotRevision, err := controller.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snapshotRevision != controller.Revision() {
		t.Fatalf("snapshot revision = %d", snapshotRevision)
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if state.Version != stateVersion || len(state.Gateways) != 3 || len(state.AccessGrants) != 2 {
		t.Fatalf("state = version %d, %d gateways, %d access grants", state.Version, len(state.Gateways), len(state.AccessGrants))
	}
	targetOwner := make(map[string]string)
	for _, target := range state.AccessGrants {
		targetOwner[target.Name] = target.GatewayPeerID
	}
	if targetOwner["a-nas"] != gwA.String() || targetOwner["b-nas"] != gwB.String() {
		t.Fatalf("persisted access-grant owners = %+v", targetOwner)
	}
	persistedModes := make(map[peer.ID]map[string]string)
	for _, gateway := range state.Gateways {
		decoded, err := peer.Decode(gateway.PeerID)
		if err != nil {
			t.Fatal(err)
		}
		persistedModes[decoded] = gateway.PrefixModes
	}
	for _, gw := range []peer.ID{gwA, gwB} {
		if persistedModes[gw]["192.168.1.0/24"] != siteModeVirtual {
			t.Fatalf("persisted mode for %s = %+v", gw, persistedModes[gw])
		}
	}
	if persistedModes[gwC]["192.168.2.0/24"] != siteModeReal {
		t.Fatalf("persisted mode for C = %+v", persistedModes[gwC])
	}

	// Diagnostics are not truth: corrupt them and verify Restore recomputes.
	for i := range state.Gateways {
		state.Gateways[i].PrefixModes = map[string]string{"192.168.1.0/24": siteModeReal}
		state.Gateways[i].ConflictGroups = map[string]string{"192.168.1.0/24": "stale-group"}
	}
	for i := range state.AccessGrants {
		state.AccessGrants[i].LastConflict = false
		state.AccessGrants[i].LastRecommendedMode = siteModeReal
	}
	mutated, err := json.Marshal(&state)
	if err != nil {
		t.Fatal(err)
	}

	restored := newTestController(t, "10.240.0.0/16")
	if err := restored.Restore(mutated); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored.Revision() != revision {
		t.Fatalf("restored revision = %d, want %d", restored.Revision(), revision)
	}
	syncA, oerr := restored.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: network,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync A: %v", oerr)
	}
	if len(syncA.GetSites()) != 3 || len(syncA.GetPrefixes()) != 1 {
		t.Fatalf("restored sites/prefixes = %d/%d", len(syncA.GetSites()), len(syncA.GetPrefixes()))
	}
	prefixA := sitePrefixFor(t, siteForPeer(t, syncA.GetSites(), gwA), "192.168.1.0/24")
	prefixB := sitePrefixFor(t, siteForPeer(t, syncA.GetSites(), gwB), "192.168.1.0/24")
	if prefixA.GetMode() != siteModeVirtual || prefixB.GetMode() != siteModeVirtual {
		t.Fatalf("restored modes = %+v / %+v", prefixA, prefixB)
	}
	if prefixA.GetConflictGroup() == "" || prefixA.GetConflictGroup() != prefixB.GetConflictGroup() ||
		prefixA.GetConflictGroup() == "stale-group" {
		t.Fatalf("restored groups = %q / %q", prefixA.GetConflictGroup(), prefixB.GetConflictGroup())
	}

	after, restoredRevision := restored.ListNetworkAccessGrants(network)
	if restoredRevision != revision || len(after) != len(before) {
		t.Fatalf("restored targets revision/len = %d/%d, want %d/%d",
			restoredRevision, len(after), revision, len(before))
	}
	for i := range before {
		if after[i].ID != before[i].ID || after[i].GatewayPeerID != before[i].GatewayPeerID ||
			after[i].VirtualPrefix != before[i].VirtualPrefix ||
			after[i].RecommendedMode != siteModeVirtual || !after[i].Conflict ||
			after[i].ConflictGroup == "" || after[i].ConflictGroup != before[i].ConflictGroup {
			t.Fatalf("restored access grant %d = %+v, want %+v", i, after[i], before[i])
		}
	}
	sync, oerr := restored.Sync(identity, &protocol.OverlaySyncRequest{SessionTag: tag})
	if oerr != nil {
		t.Fatalf("client Sync: %v", oerr)
	}
	if len(sync.GetAccessGrants()) != 2 {
		t.Fatalf("restored client access grants = %+v", sync.GetAccessGrants())
	}
	for _, target := range sync.GetAccessGrants() {
		if !target.GetConflict() || target.GetAccessMode() != siteModeVirtual {
			t.Fatalf("restored client access grant = %+v", target)
		}
	}

	// The restored diagnostics are recomputed in a new snapshot as well.
	reSnapshot, _, err := restored.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot after restore: %v", err)
	}
	var reloaded State
	if err := json.Unmarshal(reSnapshot, &reloaded); err != nil {
		t.Fatal(err)
	}
	for _, gateway := range reloaded.Gateways {
		decoded, err := peer.Decode(gateway.PeerID)
		if err != nil {
			t.Fatal(err)
		}
		if decoded == gwA || decoded == gwB {
			if gateway.PrefixModes["192.168.1.0/24"] != siteModeVirtual {
				t.Fatalf("recomputed mode for %s = %+v", gateway.PeerID, gateway.PrefixModes)
			}
		}
	}
	for _, target := range reloaded.AccessGrants {
		if target.LastRecommendedMode != siteModeVirtual || !target.LastConflict {
			t.Fatalf("recomputed access-grant diagnostics = %+v", target)
		}
	}
}

func TestRestoreInfersAccessGrantOwner(t *testing.T) {
	gateway := snapshotPeerID(t)
	state := State{
		Version:  stateVersion,
		Revision: 9,
		Gateways: []GatewayState{{
			NetworkUID:     100,
			PeerID:         gateway.String(),
			OverlayEnabled: true,
			ForwardMode:    "nat",
			Prefixes: []PrefixState{{
				RealPrefix:    "192.168.1.0/24",
				VirtualPrefix: "10.241.1.0/24",
			}},
		}},
		AccessGrants: []AccessGrantState{{
			ID:             3,
			NetworkUID:     100,
			Name:           "legacy-nas",
			RealPrefix:     "192.168.1.10/32",
			AllowedUserIDs: []uint64{7},
			Permissions:    []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}},
			Enabled:        true,
		}},
	}
	data, err := json.Marshal(&state)
	if err != nil {
		t.Fatal(err)
	}
	controller := newTestController(t, "10.240.0.0/16")
	if err := controller.Restore(data); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	targets, revision := controller.ListNetworkAccessGrants(100)
	if revision != 9 || len(targets) != 1 {
		t.Fatalf("targets/revision = %+v/%d", targets, revision)
	}
	if targets[0].GatewayPeerID != gateway.String() || !targets[0].SiteOnline ||
		targets[0].VirtualPrefix != "10.241.1.10/32" ||
		targets[0].RecommendedMode != siteModeVirtual ||
		targets[0].RecommendedAddress != "10.241.1.10" {
		t.Fatalf("restored access grant = %+v", targets[0])
	}
	snapshot, _, err := controller.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var upgraded State
	if err := json.Unmarshal(snapshot, &upgraded); err != nil {
		t.Fatal(err)
	}
	if upgraded.Version != stateVersion || len(upgraded.AccessGrants) != 1 ||
		upgraded.AccessGrants[0].GatewayPeerID != gateway.String() {
		t.Fatalf("snapshot state = version %d access grants %+v", upgraded.Version, upgraded.AccessGrants)
	}
}

func TestRestoreKeepsUnavailableAccessGrantWhenOwnerMissing(t *testing.T) {
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	state := State{
		Version:  stateVersion,
		Revision: 4,
		Gateways: []GatewayState{{
			NetworkUID:     100,
			PeerID:         gwA.String(),
			OverlayEnabled: true,
			ForwardMode:    "nat",
			Prefixes: []PrefixState{{
				RealPrefix:    "192.168.1.0/24",
				VirtualPrefix: "10.241.1.0/24",
			}},
		}},
		AccessGrants: []AccessGrantState{{
			ID:             8,
			NetworkUID:     100,
			Name:           "orphan",
			RealPrefix:     "192.168.1.10/32",
			GatewayPeerID:  gwB.String(),
			AllowedUserIDs: []uint64{7},
			Permissions:    []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}},
			Enabled:        true,
		}},
	}
	data, err := json.Marshal(&state)
	if err != nil {
		t.Fatal(err)
	}
	controller := newTestController(t, "10.240.0.0/16")
	if err := controller.Restore(data); err != nil {
		t.Fatalf("Restore with missing owner: %v", err)
	}
	targets, _ := controller.ListNetworkAccessGrants(100)
	if len(targets) != 1 {
		t.Fatalf("targets = %+v", targets)
	}
	if targets[0].SiteOnline || targets[0].RecommendedMode != "unavailable" ||
		targets[0].VirtualPrefix != "" || targets[0].UnavailableReason == "" ||
		targets[0].GatewayPeerID != gwB.String() {
		t.Fatalf("unavailable access grant = %+v", targets[0])
	}
	sync, oerr := controller.GatewaySync(gwA, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gwA), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync A: %v", oerr)
	}
	if len(sync.GetAccessGrants()) != 0 || len(sync.GetAcl()) != 0 {
		t.Fatalf("orphan access grant leaked to site A: %+v", sync)
	}

	// The preserved owner is honored when the site registers again.
	registerSite(t, controller, 100, gwB, "site-b",
		[]string{protocol.CapabilityAccessGrantRealV1}, "192.168.1.0/24")
	targets, _ = controller.ListNetworkAccessGrants(100)
	if !targets[0].SiteOnline || targets[0].RecommendedMode != siteModeReal ||
		targets[0].VirtualPrefix == "" || targets[0].UnavailableReason != "" {
		t.Fatalf("recovered access grant = %+v", targets[0])
	}
}

func TestRestoreKeepsAmbiguousLegacyAccessGrantUnavailable(t *testing.T) {
	gwA := snapshotPeerID(t)
	gwB := snapshotPeerID(t)
	state := State{
		Version:  stateVersion,
		Revision: 2,
		Gateways: []GatewayState{
			{
				NetworkUID: 100, PeerID: gwA.String(), OverlayEnabled: true, ForwardMode: "nat",
				Prefixes: []PrefixState{{RealPrefix: "192.168.1.0/24", VirtualPrefix: "10.241.1.0/24"}},
			},
			{
				NetworkUID: 100, PeerID: gwB.String(), OverlayEnabled: true, ForwardMode: "nat",
				Prefixes: []PrefixState{{RealPrefix: "192.168.1.0/24", VirtualPrefix: "10.241.2.0/24"}},
			},
		},
		AccessGrants: []AccessGrantState{{
			ID: 1, NetworkUID: 100, Name: "unowned", RealPrefix: "192.168.1.10/32",
			AllowedUserIDs: []uint64{7},
			Permissions:    []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}},
			Enabled:        true,
		}},
	}
	data, err := json.Marshal(&state)
	if err != nil {
		t.Fatal(err)
	}
	controller := newTestController(t, "10.240.0.0/16")
	if err := controller.Restore(data); err != nil {
		t.Fatalf("Restore ambiguous access grant: %v", err)
	}
	targets, _ := controller.ListNetworkAccessGrants(100)
	if len(targets) != 1 || targets[0].GatewayPeerID != "" || targets[0].SiteOnline ||
		targets[0].RecommendedMode != "unavailable" || targets[0].UnavailableReason == "" {
		t.Fatalf("ambiguous access grant = %+v", targets)
	}
}

func TestRestoreRejectsDuplicateGatewayPeer(t *testing.T) {
	gateway := snapshotPeerID(t)
	state := State{
		Version: stateVersion,
		Gateways: []GatewayState{
			{
				NetworkUID: 100, PeerID: gateway.String(), OverlayEnabled: true, ForwardMode: "nat",
				Prefixes: []PrefixState{{RealPrefix: "192.168.1.0/24", VirtualPrefix: "10.241.1.0/24"}},
			},
			{
				NetworkUID: 100, PeerID: gateway.String(), OverlayEnabled: true, ForwardMode: "nat",
				Prefixes: []PrefixState{{RealPrefix: "192.168.2.0/24", VirtualPrefix: "10.241.2.0/24"}},
			},
		},
	}
	data, err := json.Marshal(&state)
	if err != nil {
		t.Fatal(err)
	}
	controller := newTestController(t, "10.240.0.0/16")
	if err := controller.Restore(data); err == nil {
		t.Fatal("duplicate gateway peer accepted")
	}
}
