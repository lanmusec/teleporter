package httpapi

import (
	"context"
	"net/http"
	"testing"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func TestNetworkOverlayShowsGatewayMappingsAndClientVIPs(t *testing.T) {
	f := newOverlayMembershipFixture(t)
	vip, _, ok := f.controller.ClientBinding(f.device.ID)
	if !ok {
		t.Fatal("fixture has no client binding")
	}
	if err := f.env.st.PutKnownPeer(context.Background(), store.KnownPeer{
		PeerID: f.gatewayPeer.String(), NetworkUID: f.network.UID,
	}); err != nil {
		t.Fatalf("PutKnownPeer(gateway): %v", err)
	}
	if err := f.env.st.SetGatewayDisplayName(
		context.Background(), f.network.UID, f.gatewayPeer.String(), "Member Gateway"); err != nil {
		t.Fatalf("SetGatewayDisplayName: %v", err)
	}

	code, body := doJSON(t, f.admin, http.MethodGet,
		f.server+"/v1/networks/member-net/overlay", "")
	if code != http.StatusOK {
		t.Fatalf("get overlay = %d %v", code, body)
	}
	if got := uint64(body["network_uid"].(float64)); got != f.network.UID {
		t.Fatalf("network_uid = %d, want %d", got, f.network.UID)
	}
	if body["revision"].(float64) == 0 {
		t.Fatal("revision is zero")
	}
	if body["online_clients"].(float64) != 1 {
		t.Fatalf("online_clients = %v", body["online_clients"])
	}

	gateways, ok := body["gateways"].([]any)
	if !ok || len(gateways) != 1 {
		t.Fatalf("gateways = %#v", body["gateways"])
	}
	gw, ok := gateways[0].(map[string]any)
	if !ok || gw["peer_id"] != f.gatewayPeer.String() || gw["display_name"] != "Member Gateway" {
		t.Fatalf("gateway = %#v", gateways[0])
	}
	mappings, ok := gw["mappings"].([]any)
	if !ok || len(mappings) != 1 {
		t.Fatalf("mappings = %#v", gw["mappings"])
	}
	mapping, ok := mappings[0].(map[string]any)
	if !ok || mapping["real_prefix"] != "192.168.31.0/24" || mapping["virtual_prefix"] == "" {
		t.Fatalf("mapping = %#v", mappings[0])
	}

	clients, ok := body["clients"].([]any)
	if !ok || len(clients) != 1 {
		t.Fatalf("clients = %#v", body["clients"])
	}
	client, ok := clients[0].(map[string]any)
	if !ok || client["virtual_ip"] != vip.String() {
		t.Fatalf("client = %#v, want vip %s", clients[0], vip)
	}
	if client["device_id"].(float64) != float64(f.device.ID) {
		t.Fatalf("device_id = %v, want %d", client["device_id"], f.device.ID)
	}
	if client["peer_id"] != f.clientPeerID.String() {
		t.Fatalf("peer_id = %v, want %s", client["peer_id"], f.clientPeerID)
	}
	if client["user_id"].(float64) != float64(f.alice.ID) {
		t.Fatalf("user_id = %v, want %d", client["user_id"], f.alice.ID)
	}
	if client["username"] != "alice-member" {
		t.Fatalf("username = %v", client["username"])
	}
	if client["device_name"] != "laptop" {
		t.Fatalf("device_name = %v", client["device_name"])
	}
}

func TestNetworkOverlayForbiddenForMember(t *testing.T) {
	f := newOverlayMembershipFixture(t)
	code, body := doJSON(t, f.member, http.MethodGet,
		f.server+"/v1/networks/member-net/overlay", "")
	if code != http.StatusForbidden {
		t.Fatalf("member get overlay = %d %v", code, body)
	}
	if body["error"] != "forbidden" {
		t.Fatalf("member get overlay body = %v", body)
	}
}

func TestNetworkOverlayEmptyNetwork(t *testing.T) {
	f := newOverlayMembershipFixture(t)
	if err := f.env.st.CreateNetwork(context.Background(), store.Network{
		ID: "empty-net", Name: "Empty", OwnerUserID: f.env.user.ID,
	}); err != nil {
		t.Fatal(err)
	}
	code, body := doJSON(t, f.admin, http.MethodGet,
		f.server+"/v1/networks/empty-net/overlay", "")
	if code != http.StatusOK {
		t.Fatalf("empty overlay = %d %v", code, body)
	}
	if body["online_clients"].(float64) != 0 {
		t.Fatalf("empty online_clients = %v", body["online_clients"])
	}
	if len(body["gateways"].([]any)) != 0 || len(body["clients"].([]any)) != 0 {
		t.Fatalf("empty network leaked overlay data: %v", body)
	}
}
