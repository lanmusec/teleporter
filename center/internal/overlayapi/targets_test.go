package overlayapi

import (
	"errors"
	"net/netip"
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

func targetACLRules(resp *protocol.OverlayGatewaySyncResponse, dest string) []*protocol.OverlayAclRule {
	var out []*protocol.OverlayAclRule
	for _, rule := range resp.GetAcl() {
		if rule.GetDestPrefix() == dest {
			out = append(out, rule)
		}
	}
	return out
}

func TestTargetsCompileToUserDevices(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := peer.ID("gateway-targets")
	registered := registerGateway(t, controller, 100, gateway, "192.168.31.0/24")
	realPrefix := netip.MustParsePrefix("192.168.31.0/24")
	virtualPrefix := netip.MustParsePrefix(registered.Prefixes[0].VirtualPrefix)
	targetAddr := netip.MustParseAddr("192.168.31.90")
	virtualAddr, err := overlay.MapAddr(targetAddr, realPrefix, virtualPrefix)
	if err != nil {
		t.Fatalf("MapAddr: %v", err)
	}
	virtualTarget := netip.PrefixFrom(virtualAddr, 32).String()

	joinUserDevice(t, controller, 100, 42, 7, peer.ID("device-42"))
	joinUserDevice(t, controller, 100, 43, 8, peer.ID("device-43"))

	saved, revision, err := controller.ReplaceNetworkTargets(100, []TargetSpec{{
		RealPrefix:     targetAddr.String() + "/32",
		AllowedUserIDs: []uint64{7},
		Permissions: []TargetPermission{
			{Protocol: "tcp", Ports: "443"},
			{Protocol: "icmp"},
		},
		Enabled: true,
	}})
	if err != nil {
		t.Fatalf("ReplaceNetworkTargets: %v", err)
	}
	if len(saved) != 1 || saved[0].VirtualPrefix != virtualTarget || saved[0].ID == 0 {
		t.Fatalf("saved targets = %+v", saved)
	}
	if revision != controller.Revision() {
		t.Fatalf("revision = %d, controller = %d", revision, controller.Revision())
	}
	if got := saved[0].Permissions[1]; got.Protocol != "icmp" || got.Ports != "any" {
		t.Fatalf("normalized permission = %+v", got)
	}

	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	rules := targetACLRules(syncResp, virtualTarget)
	if len(rules) != 2 {
		t.Fatalf("target ACL rules = %+v", rules)
	}
	for _, rule := range rules {
		if len(rule.GetDeviceIds()) != 1 || rule.GetDeviceIds()[0] != 42 {
			t.Fatalf("target rule devices = %v, want [42]", rule.GetDeviceIds())
		}
		if rule.GetAction() != "allow" || rule.GetRevision() != controller.Revision() {
			t.Fatalf("target rule = %+v", rule)
		}
	}

	// A second device belonging to the allowed user is included on the next
	// gateway sync without changing the target entry.
	joinUserDevice(t, controller, 100, 44, 7, peer.ID("device-44"))
	syncResp, oerr = controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync after join: %v", oerr)
	}
	rules = targetACLRules(syncResp, virtualTarget)
	if len(rules) != 2 {
		t.Fatalf("target ACL rules after join = %+v", rules)
	}
	for _, rule := range rules {
		if got := rule.GetDeviceIds(); len(got) != 2 || got[0] != 42 || got[1] != 44 {
			t.Fatalf("target rule devices after join = %v, want [42 44]", got)
		}
	}

	// Disabling the target removes all generated rules; the gateway then falls
	// back to its default drop.
	if _, _, err := controller.ReplaceNetworkTargets(100, []TargetSpec{{
		RealPrefix:     targetAddr.String() + "/32",
		AllowedUserIDs: []uint64{7},
		Permissions:    []TargetPermission{{Protocol: "any"}},
		Enabled:        false,
	}}); err != nil {
		t.Fatalf("disable target: %v", err)
	}
	syncResp, oerr = controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil || len(targetACLRules(syncResp, virtualTarget)) != 0 {
		t.Fatalf("disabled target emitted ACL: %+v, %v", syncResp.GetAcl(), oerr)
	}
}

func TestTargetValidationAndMapping(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	registerGateway(t, controller, 100, peer.ID("gateway-validation"), "192.168.31.0/24")
	valid := TargetSpec{
		RealPrefix:     "192.168.31.90/32",
		AllowedUserIDs: []uint64{7},
		Permissions:    []TargetPermission{{Protocol: "tcp", Ports: "443"}},
		Enabled:        true,
	}
	revision := controller.Revision()

	cases := []struct {
		name   string
		specs  []TargetSpec
		mapped bool
	}{
		{"no allowed users", []TargetSpec{{RealPrefix: valid.RealPrefix, Permissions: valid.Permissions, Enabled: true}}, true},
		{"zero user", []TargetSpec{{RealPrefix: valid.RealPrefix, AllowedUserIDs: []uint64{0}, Permissions: valid.Permissions, Enabled: true}}, true},
		{"no permissions", []TargetSpec{{RealPrefix: valid.RealPrefix, AllowedUserIDs: valid.AllowedUserIDs, Enabled: true}}, true},
		{"cidr target", []TargetSpec{{RealPrefix: "192.168.31.0/24", AllowedUserIDs: valid.AllowedUserIDs, Permissions: valid.Permissions, Enabled: true}}, true},
		{"unsupported protocol", []TargetSpec{{RealPrefix: valid.RealPrefix, AllowedUserIDs: valid.AllowedUserIDs, Permissions: []TargetPermission{{Protocol: "sctp"}}, Enabled: true}}, true},
		{"ports on icmp", []TargetSpec{{RealPrefix: valid.RealPrefix, AllowedUserIDs: valid.AllowedUserIDs, Permissions: []TargetPermission{{Protocol: "icmp", Ports: "443"}}, Enabled: true}}, true},
		{"duplicate real", []TargetSpec{valid, valid}, true},
		{"outside mapping", []TargetSpec{{RealPrefix: "192.168.32.90/32", AllowedUserIDs: valid.AllowedUserIDs, Permissions: valid.Permissions, Enabled: true}}, false},
		{"no gateway", []TargetSpec{{RealPrefix: valid.RealPrefix, AllowedUserIDs: valid.AllowedUserIDs, Permissions: valid.Permissions, Enabled: true}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			network := uint64(100)
			if tc.name == "no gateway" {
				network = 200
			}
			_, _, err := controller.ReplaceNetworkTargets(network, tc.specs)
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.mapped && errors.Is(err, ErrTargetMappingUnavailable) {
				t.Fatalf("unexpected mapping error: %v", err)
			}
			if !tc.mapped && !errors.Is(err, ErrTargetMappingUnavailable) {
				t.Fatalf("want ErrTargetMappingUnavailable, got %v", err)
			}
		})
	}
	if controller.Revision() != revision {
		t.Fatalf("invalid targets bumped revision from %d to %d", revision, controller.Revision())
	}

	// Duplicate permissions are collapsed; ports are canonicalized.
	saved, _, err := controller.ReplaceNetworkTargets(100, []TargetSpec{{
		RealPrefix:     valid.RealPrefix,
		AllowedUserIDs: []uint64{7, 7},
		Permissions: []TargetPermission{
			{Protocol: "tcp", Ports: "443, 8443"},
			{Protocol: "tcp", Ports: "443,8443"},
		},
		Enabled: true,
	}})
	if err != nil {
		t.Fatalf("normalize target: %v", err)
	}
	if len(saved) != 1 || len(saved[0].AllowedUserIDs) != 1 ||
		len(saved[0].Permissions) != 1 || saved[0].Permissions[0].Ports != "443,8443" {
		t.Fatalf("normalized target = %+v", saved)
	}
}

func TestTargetSnapshotRestore(t *testing.T) {
	gateway := snapshotPeerID(t)
	client := snapshotPeerID(t)
	controller := newTestController(t, "10.240.0.0/16")
	registerGateway(t, controller, 100, gateway, "192.168.31.0/24")
	joinUserDevice(t, controller, 100, 42, 7, client)
	if _, _, err := controller.ReplaceNetworkTargets(100, []TargetSpec{{
		RealPrefix:     "192.168.31.90/32",
		AllowedUserIDs: []uint64{7},
		Permissions:    []TargetPermission{{Protocol: "icmp"}},
		Enabled:        true,
	}}); err != nil {
		t.Fatalf("ReplaceNetworkTargets: %v", err)
	}
	want, _ := controller.ListNetworkTargets(100)
	data, revision, err := controller.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	restored := newTestController(t, "10.240.0.0/16")
	if err := restored.Restore(data); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got, gotRevision := restored.ListNetworkTargets(100)
	if gotRevision != revision || len(got) != 1 || got[0].VirtualPrefix != want[0].VirtualPrefix {
		t.Fatalf("restored targets = %+v revision %d, want %+v revision %d", got, gotRevision, want, revision)
	}
	syncResp, oerr := restored.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync after restore: %v", oerr)
	}
	rules := targetACLRules(syncResp, want[0].VirtualPrefix)
	if len(rules) != 1 || len(rules[0].GetDeviceIds()) != 1 || rules[0].GetDeviceIds()[0] != 42 {
		t.Fatalf("restored target ACL = %+v", rules)
	}
}

func TestTargetSuppressesLegacyGatewayAutoAllow(t *testing.T) {
	controller := newTestController(t, "10.240.0.0/16")
	gateway := peer.ID("gateway-legacy-target")
	mapped, oerr := controller.RegisterGateway(gateway, &protocol.OverlayGatewayRegisterRequest{
		PeerId:             []byte(gateway),
		NetworkUid:         100,
		RelayAddrs:         []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:       []string{"192.168.31.0/24"},
		AllowedRealTargets: []string{"192.168.31.90"},
		OverlayEnabled:     true,
	})
	if oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}
	virtual, err := overlay.MapAddr(
		netip.MustParseAddr("192.168.31.90"),
		netip.MustParsePrefix("192.168.31.0/24"),
		netip.MustParsePrefix(mapped.Prefixes[0].VirtualPrefix),
	)
	if err != nil {
		t.Fatalf("MapAddr: %v", err)
	}
	dest := netip.PrefixFrom(virtual, 32).String()
	joinUserDevice(t, controller, 100, 42, 7, peer.ID("legacy-device"))

	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync before target: %v", oerr)
	}
	rules := targetACLRules(syncResp, dest)
	if len(rules) != 1 || len(rules[0].GetDeviceIds()) != 0 {
		t.Fatalf("legacy auto-allow = %+v, want one any-device allow", rules)
	}

	if _, _, err := controller.ReplaceNetworkTargets(100, []TargetSpec{{
		RealPrefix:     "192.168.31.90/32",
		AllowedUserIDs: []uint64{7},
		Permissions:    []TargetPermission{{Protocol: "icmp"}},
		Enabled:        true,
	}}); err != nil {
		t.Fatalf("ReplaceNetworkTargets: %v", err)
	}
	syncResp, oerr = controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync after target: %v", oerr)
	}
	rules = targetACLRules(syncResp, dest)
	if len(rules) != 1 || len(rules[0].GetDeviceIds()) != 1 || rules[0].GetDeviceIds()[0] != 42 {
		t.Fatalf("target rules = %+v, want only the allowed device", rules)
	}

	// A disabled target still governs the destination, so the legacy any/any
	// allow must not reappear while the target is denied.
	if _, _, err := controller.ReplaceNetworkTargets(100, []TargetSpec{{
		RealPrefix:     "192.168.31.90/32",
		AllowedUserIDs: []uint64{7},
		Permissions:    []TargetPermission{{Protocol: "icmp"}},
		Enabled:        false,
	}}); err != nil {
		t.Fatalf("disable target: %v", err)
	}
	syncResp, oerr = controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: 100,
	})
	if oerr != nil || len(targetACLRules(syncResp, dest)) != 0 {
		t.Fatalf("disabled target leaked rules: %+v, %v", syncResp.GetAcl(), oerr)
	}
}
