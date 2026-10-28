package overlayapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
)

func joinUserDevice(t *testing.T, controller *Controller, network, device, user uint64, peerID peer.ID) {
	t.Helper()
	_, oerr := controller.Join(Identity{
		DeviceID: device,
		UserID:   user,
		PeerID:   peerID,
		Networks: []uint64{network},
	}, &protocol.OverlayJoinRequest{Networks: []uint64{network}})
	if oerr != nil {
		t.Fatalf("Join(%d): %v", device, oerr)
	}
}

func TestClientVisibleAccessGrantsNetworkWide(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := testPeerID(t, "gateway-client-targets")
	registered := registerGateway(t, controller, 100, gateway, "192.168.31.0/24")
	realPrefix := netip.MustParsePrefix("192.168.31.0/24")
	virtualPrefix := netip.MustParsePrefix(registered.Prefixes[0].VirtualPrefix)
	joinUserDevice(t, controller, 100, 42, 7, testPeerID(t, "device-user-7"))
	joinUserDevice(t, controller, 100, 43, 8, testPeerID(t, "device-user-8"))

	saved, _, err := controller.ReplaceNetworkAccessGrants(100, []AccessGrantSpec{
		{
			Name:        "nas",
			RealPrefix:  "192.168.31.90/32",
			Permissions: []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}},
			Enabled:     true,
		},
		{
			Name:        "printer",
			RealPrefix:  "192.168.31.91/32",
			Permissions: []AccessGrantPermission{{Protocol: "icmp"}},
			Enabled:     true,
		},
		{
			Name:        "disabled",
			RealPrefix:  "192.168.31.92/32",
			Permissions: []AccessGrantPermission{{Protocol: "icmp"}},
			Enabled:     false,
		},
	})
	if err != nil {
		t.Fatalf("ReplaceNetworkAccessGrants: %v", err)
	}
	wantVirtual, err := overlay.MapAddr(netip.MustParseAddr("192.168.31.90"), realPrefix, virtualPrefix)
	if err != nil {
		t.Fatalf("MapAddr: %v", err)
	}

	joinResp, oerr := controller.Join(Identity{
		DeviceID: 42, UserID: 7, PeerID: testPeerID(t, "device-user-7"), Networks: []uint64{100},
	}, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	targets := joinResp.GetAccessGrants()
	if len(targets) != 2 {
		t.Fatalf("client access grants = %+v, want both enabled network grants", targets)
	}
	if got := targets[0]; got.GetName() != "nas" || got.GetNetworkUid() != 100 ||
		got.GetVirtualAddress() != wantVirtual.String() || got.GetId() != saved[0].ID {
		t.Fatalf("client access grant = %+v, want name=nas address=%s", got, wantVirtual)
	}
	if got := targets[1]; got.GetName() != "printer" || got.GetId() != saved[1].ID {
		t.Fatalf("client access grant = %+v, want name=printer", got)
	}

	syncResp, oerr := controller.Sync(Identity{
		DeviceID: 42, UserID: 7, PeerID: testPeerID(t, "device-user-7"), Networks: []uint64{100},
	}, &protocol.OverlaySyncRequest{SessionTag: joinResp.GetSessionTag()})
	if oerr != nil {
		t.Fatalf("Sync: %v", oerr)
	}
	if got := syncResp.GetAccessGrants(); len(got) != 2 || got[0].GetName() != "nas" || got[1].GetName() != "printer" {
		t.Fatalf("sync access grants = %+v, want both network grants", got)
	}

	otherResp, oerr := controller.Join(Identity{
		DeviceID: 43, UserID: 8, PeerID: testPeerID(t, "device-user-8"), Networks: []uint64{100},
	}, &protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("Join other user: %v", oerr)
	}
	if got := otherResp.GetAccessGrants(); len(got) != 2 || got[0].GetName() != "nas" || got[1].GetName() != "printer" {
		t.Fatalf("other user access grants = %+v, want both network grants", got)
	}
}

func TestAccessGrantValidationAndMapping(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	registerGateway(t, controller, 100, testPeerID(t, "gateway-validation"), "192.168.31.0/24")
	valid := AccessGrantSpec{
		Name:        "file-server",
		RealPrefix:  "192.168.31.90/32",
		Permissions: []AccessGrantPermission{{Protocol: "tcp", Ports: "443"}},
		Enabled:     true,
	}
	revision := controller.Revision()

	cases := []struct {
		name   string
		specs  []AccessGrantSpec
		mapped bool
	}{
		{"no name", []AccessGrantSpec{{RealPrefix: valid.RealPrefix, Permissions: valid.Permissions, Enabled: true}}, true},
		{"blank name", []AccessGrantSpec{{Name: "  ", RealPrefix: valid.RealPrefix, Permissions: valid.Permissions, Enabled: true}}, true},
		{"long name", []AccessGrantSpec{{Name: strings.Repeat("x", 65), RealPrefix: valid.RealPrefix, Permissions: valid.Permissions, Enabled: true}}, true},
		{"no permissions", []AccessGrantSpec{{Name: valid.Name, RealPrefix: valid.RealPrefix, Enabled: true}}, true},
		{"cidr target", []AccessGrantSpec{{Name: valid.Name, RealPrefix: "192.168.31.0/24", Permissions: valid.Permissions, Enabled: true}}, true},
		{"unsupported protocol", []AccessGrantSpec{{Name: valid.Name, RealPrefix: valid.RealPrefix, Permissions: []AccessGrantPermission{{Protocol: "sctp"}}, Enabled: true}}, true},
		{"ports on icmp", []AccessGrantSpec{{Name: valid.Name, RealPrefix: valid.RealPrefix, Permissions: []AccessGrantPermission{{Protocol: "icmp", Ports: "443"}}, Enabled: true}}, true},
		{"duplicate real", []AccessGrantSpec{valid, valid}, true},
		{"outside mapping", []AccessGrantSpec{{Name: valid.Name, RealPrefix: "192.168.32.90/32", Permissions: valid.Permissions, Enabled: true}}, false},
		{"no gateway", []AccessGrantSpec{{Name: valid.Name, RealPrefix: valid.RealPrefix, Permissions: valid.Permissions, Enabled: true}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			network := uint64(100)
			if tc.name == "no gateway" {
				network = 200
			}
			_, _, err := controller.ReplaceNetworkAccessGrants(network, tc.specs)
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.mapped && errors.Is(err, ErrAccessGrantMappingUnavailable) {
				t.Fatalf("unexpected mapping error: %v", err)
			}
			if !tc.mapped && !errors.Is(err, ErrAccessGrantMappingUnavailable) {
				t.Fatalf("want ErrAccessGrantMappingUnavailable, got %v", err)
			}
		})
	}
	if controller.Revision() != revision {
		t.Fatalf("invalid access grants bumped revision from %d to %d", revision, controller.Revision())
	}

	// Duplicate permissions are collapsed; ports are canonicalized.
	saved, _, err := controller.ReplaceNetworkAccessGrants(100, []AccessGrantSpec{{
		Name:       "  file-server  ",
		RealPrefix: valid.RealPrefix,
		Permissions: []AccessGrantPermission{
			{Protocol: "tcp", Ports: "443, 8443"},
			{Protocol: "tcp", Ports: "443,8443"},
		},
		Enabled: true,
	}})
	if err != nil {
		t.Fatalf("normalize access grant: %v", err)
	}
	if len(saved) != 1 || saved[0].Name != "file-server" ||
		len(saved[0].Permissions) != 1 || saved[0].Permissions[0].Ports != "443,8443" {
		t.Fatalf("normalized access grant = %+v", saved)
	}
}

func TestAccessGrantSnapshotRestore(t *testing.T) {
	gateway := snapshotPeerID(t)
	client := snapshotPeerID(t)
	controller := newTestController(t, "10.240.0.0/16")
	registerGateway(t, controller, 100, gateway, "192.168.31.0/24")
	joinUserDevice(t, controller, 100, 42, 7, client)
	if _, _, err := controller.ReplaceNetworkAccessGrants(100, []AccessGrantSpec{{
		Name:        "file-server",
		RealPrefix:  "192.168.31.90/32",
		Permissions: []AccessGrantPermission{{Protocol: "icmp"}},
		Enabled:     true,
	}}); err != nil {
		t.Fatalf("ReplaceNetworkAccessGrants: %v", err)
	}
	want, _ := controller.ListNetworkAccessGrants(100)
	data, revision, err := controller.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	restored := newTestController(t, "10.240.0.0/16")
	if err := restored.Restore(data); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got, gotRevision := restored.ListNetworkAccessGrants(100)
	if gotRevision != revision || len(got) != 1 || got[0].Name != "file-server" ||
		got[0].VirtualPrefix != want[0].VirtualPrefix {
		t.Fatalf("restored access grants = %+v revision %d, want %+v revision %d", got, gotRevision, want, revision)
	}
	syncResp, oerr := restored.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync after restore: %v", oerr)
	}
	if got := syncResp.GetAccessGrants(); len(got) != 1 ||
		got[0].GetVirtualAddress() != hostOf(t, want[0].VirtualPrefix) {
		t.Fatalf("restored gateway access grants = %+v", got)
	}

	// Snapshots from before names were introduced restore with a stable
	// fallback instead of failing or exposing an unnamed access grant.
	var unnamed map[string]any
	if err := json.Unmarshal(data, &unnamed); err != nil {
		t.Fatalf("unmarshal unnamed snapshot: %v", err)
	}
	rawGrants, ok := unnamed["access_grants"].([]any)
	if !ok || len(rawGrants) != 1 {
		t.Fatalf("unnamed access grants = %#v", unnamed["access_grants"])
	}
	delete(rawGrants[0].(map[string]any), "name")
	unnamedData, err := json.Marshal(unnamed)
	if err != nil {
		t.Fatalf("marshal unnamed snapshot: %v", err)
	}
	unnamedController := newTestController(t, "10.240.0.0/16")
	if err := unnamedController.Restore(unnamedData); err != nil {
		t.Fatalf("restore unnamed access grant: %v", err)
	}
	unnamedGrants, _ := unnamedController.ListNetworkAccessGrants(100)
	if len(unnamedGrants) != 1 || unnamedGrants[0].Name != fmt.Sprintf("Access grant #%d", want[0].ID) {
		t.Fatalf("unnamed access grants = %+v", unnamedGrants)
	}
}
