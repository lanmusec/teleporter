package overlayapi

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	protocol "github.com/lanmusec/teleporter/proto"
)

func snapshotPeerID(t *testing.T) peer.ID {
	t.Helper()
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestControllerSnapshotRestore(t *testing.T) {
	gatewayB := snapshotPeerID(t)
	gatewayC := snapshotPeerID(t)
	gatewayD := snapshotPeerID(t)
	clientPeer := snapshotPeerID(t)
	clientPeer2 := snapshotPeerID(t)

	controller := newTestController(t, "10.240.0.0/16")
	b := registerGateway(t, controller, 100, gatewayB, "192.168.31.0/24")
	c := registerGateway(t, controller, 101, gatewayC, "192.168.31.0/24")
	identity := Identity{DeviceID: 42, UserID: 1, PeerID: clientPeer, Networks: []uint64{100, 101}}
	join, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100, 101}})
	if oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}
	vip := join.VirtualIp
	if _, oerr := controller.Heartbeat(identity, &protocol.OverlayHeartbeatRequest{
		GatewayPeerId: []byte(gatewayB),
		Relay:         "relay-b",
		SessionTag:    join.GetSessionTag(),
	}); oerr != nil {
		t.Fatalf("Heartbeat: %v", oerr)
	}
	data, revision, err := controller.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if revision != controller.Revision() {
		t.Fatalf("snapshot revision %d != controller %d", revision, controller.Revision())
	}

	restored := newTestController(t, "10.240.0.0/16")
	if err := restored.Restore(data); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored.Revision() != revision {
		t.Fatalf("restored revision = %d, want %d", restored.Revision(), revision)
	}
	restoredVIP, _, ok := restored.ClientBinding(42)
	if !ok || restoredVIP.String() != vip {
		t.Fatalf("restored binding = %s, %v; want %s", restoredVIP, ok, vip)
	}
	syncB, oerr := restored.GatewaySync(gatewayB, &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(gatewayB),
		NetworkUid: 100,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync B: %v", oerr)
	}
	if len(syncB.Clients) != 1 || syncB.Clients[0].GetVirtualIp() != vip ||
		peer.ID(syncB.Clients[0].GetPeerId()).String() != clientPeer.String() {
		t.Fatalf("restored gateway B sync: %+v", syncB)
	}
	if len(syncB.Prefixes) != 1 || syncB.Prefixes[0].GetVirtualPrefix() != b.Prefixes[0].GetVirtualPrefix() {
		t.Fatalf("restored prefixes = %+v, want %s", syncB.Prefixes, b.Prefixes[0].GetVirtualPrefix())
	}

	// Sessions are memory-only: Restore keeps the binding but drops the session,
	// and the next Sync with the same authenticated identity adopts one.
	syncAfterRestore, oerr := restored.Sync(identity, &protocol.OverlaySyncRequest{
		SessionTag: join.GetSessionTag(),
	})
	if oerr != nil || syncAfterRestore.GetVirtualIp() != vip {
		t.Fatalf("Sync after restore = %+v, %v; want VIP %s", syncAfterRestore, oerr, vip)
	}

	// A re-join with the same stable PeerID keeps the restored stable VIP.
	rejoin, oerr := restored.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100, 101}})
	if oerr != nil {
		t.Fatalf("rejoin: %v", oerr)
	}
	if rejoin.VirtualIp != vip {
		t.Fatalf("rejoin VIP = %s, want %s", rejoin.VirtualIp, vip)
	}

	// The restored client address is reserved for other peers.
	other, oerr := restored.Join(Identity{DeviceID: 43, UserID: 1, PeerID: clientPeer2, Networks: []uint64{100}},
		&protocol.OverlayJoinRequest{Networks: []uint64{100}})
	if oerr != nil {
		t.Fatalf("new client join: %v", oerr)
	}
	if other.VirtualIp == vip {
		t.Fatalf("new client reused restored VIP %s", vip)
	}

	// The restored virtual segment is reserved for new gateway mappings.
	newGateway := registerGateway(t, restored, 102, gatewayD, "192.168.31.0/24")
	if newGateway.Prefixes[0].GetVirtualPrefix() == c.Prefixes[0].GetVirtualPrefix() ||
		newGateway.Prefixes[0].GetVirtualPrefix() == b.Prefixes[0].GetVirtualPrefix() {
		t.Fatalf("new gateway reused restored segment %s", newGateway.Prefixes[0].GetVirtualPrefix())
	}

	// Restore requires an empty controller.
	if err := restored.Restore(data); err == nil {
		t.Fatal("restore over a live controller was accepted")
	}
}

func TestControllerRestoreInvalidState(t *testing.T) {
	validPeer := snapshotPeerID(t)
	clientPeerA := snapshotPeerID(t)
	clientPeerB := snapshotPeerID(t)
	validGateway := func(network uint64) GatewayState {
		return GatewayState{
			NetworkUID:     network,
			PeerID:         validPeer.String(),
			OverlayEnabled: true,
			ForwardMode:    "nat",
			Prefixes: []PrefixState{{
				RealPrefix:    "192.168.31.0/24",
				VirtualPrefix: "10.241.0.0/24",
			}},
		}
	}
	validClient := func(deviceID uint64, clientPeer peer.ID, vip string) ClientState {
		return ClientState{
			DeviceID:  deviceID,
			PeerID:    clientPeer.String(),
			VirtualIP: vip,
			Networks:  []uint64{100},
		}
	}

	cases := []struct {
		name  string
		state State
	}{
		{"version", State{Version: 2}},
		{"invalid gateway peer", State{Version: stateVersion, Gateways: []GatewayState{{
			NetworkUID: 100, PeerID: "not-a-peer", Prefixes: validGateway(100).Prefixes,
		}}}},
		{"overlapping virtual segments", State{Version: stateVersion, Gateways: []GatewayState{
			validGateway(100), validGateway(101),
		}}},
		{"allowed real address outside real prefixes", State{Version: stateVersion, Gateways: []GatewayState{{
			NetworkUID: 100, PeerID: validPeer.String(), Prefixes: validGateway(100).Prefixes,
			AllowedRealAddresses: []string{"192.168.32.1"},
		}}}},
		{"duplicate VIP", State{Version: stateVersion, Gateways: []GatewayState{validGateway(100)}, Clients: []ClientState{
			validClient(42, clientPeerA, "10.240.0.1"), validClient(43, clientPeerB, "10.240.0.1"),
		}}},
		{"duplicate client peer id", State{Version: stateVersion, Gateways: []GatewayState{validGateway(100)}, Clients: []ClientState{
			validClient(42, clientPeerA, "10.240.0.1"), validClient(43, clientPeerA, "10.240.0.2"),
		}}},
		{"VIP outside pool", State{Version: stateVersion, Gateways: []GatewayState{validGateway(100)}, Clients: []ClientState{
			validClient(42, clientPeerA, "192.0.2.1"),
		}}},
		{"invalid last gateway", State{Version: stateVersion, Clients: []ClientState{{
			DeviceID: 42, PeerID: validPeer.String(), VirtualIP: "10.240.0.1",
			LastGateway: "not-a-peer",
		}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(&tc.state)
			if err != nil {
				t.Fatal(err)
			}
			controller := newTestController(t, "10.240.0.0/16")
			if err := controller.Restore(data); err == nil {
				t.Fatalf("invalid state accepted: %s", data)
			}
			if got := clientCount(controller); got != 0 {
				t.Fatalf("failed restore left %d clients", got)
			}
		})
	}

	controller := newTestController(t, "10.240.0.0/16")
	if err := controller.Restore([]byte("{")); err == nil {
		t.Fatal("malformed JSON accepted")
	}
}

func TestControllerRestoreRejectsLegacySnapshot(t *testing.T) {
	cases := []struct {
		name string
		data string
		want string
	}{
		{"version 1", `{"version":1}`, "unsupported version 1 (need 4)"},
		{"version 2", `{"version":2,"targets":[]}`, "unsupported version 2 (need 4)"},
		{"version 3", `{"version":3,"access_grants":[]}`, "unsupported version 3 (need 4)"},
		{"missing version", `{"revision":1}`, "unsupported version 0 (need 4)"},
		{"v4 legacy top-level targets", `{"version":4,"targets":[]}`, `unknown field "targets"`},
		{"v4 legacy next target id", `{"version":4,"next_target_id":2}`, `unknown field "next_target_id"`},
		{"v4 legacy gateway allowlist",
			`{"version":4,"gateways":[{"network_uid":1,"peer_id":"x","prefixes":[],"allowed_targets":[]}]}`,
			`unknown field "allowed_targets"`},
		{"v4 legacy ACL state", `{"version":4,"acl":[]}`, `unknown field "acl"`},
		{"v4 per-user access grant",
			`{"version":4,"access_grants":[{"network_uid":1,"real_prefix":"192.168.31.90/32","permissions":[],"enabled":true,"allowed_user_ids":[7]}]}`,
			`unknown field "allowed_user_ids"`},
		{"v4 unknown field", `{"version":4,"extra":true}`, `unknown field "extra"`},
		{"trailing data", `{"version":4} {}`, "trailing data"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			controller := newTestController(t, "10.240.0.0/16")
			err := controller.Restore([]byte(tc.data))
			if err == nil {
				t.Fatalf("legacy state accepted: %s", tc.data)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Restore error = %v, want %q", err, tc.want)
			}
			if got := clientCount(controller); got != 0 {
				t.Fatalf("failed restore left %d clients", got)
			}
		})
	}
}

func clientCount(c *Controller) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.clients)
}
