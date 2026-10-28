package httpapi

import (
	"context"
	"net/http"
	"net/netip"
	"testing"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
	protocol "github.com/lanmusec/teleporter/proto"
)

// TestDeviceRevokeReleasesOverlayBinding verifies the admin device revoke path
// drops the active VIP/peer binding through the real overlay controller.
func TestDeviceRevokeReleasesOverlayBinding(t *testing.T) {
	st, _ := seedAdminStore(t)
	alice := mustCreateUser(t, st, "alice", store.UserRoleUser)
	device, err := st.CreateClientDevice(context.Background(), store.ClientDevice{
		UserID: alice.ID, PeerID: "device-peer", Name: "laptop", Platform: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}

	pools, err := overlay.NewPools(
		netip.MustParsePrefix("10.240.0.0/12"),
		netip.MustParsePrefix("10.240.0.0/16"),
		netip.MustParsePrefix("10.241.0.0/16"),
		[]netip.Prefix{netip.MustParsePrefix("10.240.255.0/24")},
	)
	if err != nil {
		t.Fatal(err)
	}
	controller := newOverlayTestController(t, pools)
	gateway := testOverlayPeerID(t, "gateway-overlay")
	if _, oerr := controller.RegisterGateway(gateway, &protocol.OverlayGatewayRegisterRequest{
		PeerId:               []byte(gateway),
		NetworkUid:           100,
		RelayAddrs:           []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:         []string{"192.168.31.0/24"},
		OverlayEnabled:       true,
		AllowedRealAddresses: []string{"192.168.31.80"},
	}); oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}
	identity := overlayapi.Identity{
		DeviceID: device.ID, UserID: alice.ID, PeerID: testOverlayPeerID(t, "device-client"), Networks: []uint64{100},
	}
	if _, oerr := controller.Join(identity, &protocol.OverlayJoinRequest{Networks: []uint64{100}}); oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}

	h, err := Handler(Options{
		Store:           st,
		Log:             discardLogger(),
		Auth:            AuthConfig{},
		PeerID:          "test-peer",
		OverlayRevoker:  controller,
		OverlaySessions: controller,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	adminClient, _ := loginAs(t, srv, "admin", testPassword)

	code, body := doJSON(t, adminClient, http.MethodGet,
		srv.URL+"/v1/users/"+itoa(alice.ID)+"/devices", "")
	if code != http.StatusOK {
		t.Fatalf("list devices = %d %v", code, body)
	}
	if got := body["devices"].([]any)[0].(map[string]any)["online"]; got != true {
		t.Fatalf("joined device online = %v, want true", got)
	}

	code, body = doJSON(t, adminClient, http.MethodDelete,
		srv.URL+"/v1/users/"+itoa(alice.ID)+"/devices/"+itoa(device.ID), "")
	if code != http.StatusOK {
		t.Fatalf("revoke device = %d %v", code, body)
	}
	if body["overlay_released"] != true {
		t.Fatalf("overlay binding not released: %v", body)
	}
	if _, _, ok := controller.ClientBinding(device.ID); ok {
		t.Fatal("overlay client binding still exists after device revoke")
	}

	code, body = doJSON(t, adminClient, http.MethodGet,
		srv.URL+"/v1/users/"+itoa(alice.ID)+"/devices", "")
	if code != http.StatusOK {
		t.Fatalf("list devices after revoke = %d %v", code, body)
	}
	deviceView := body["devices"].([]any)[0].(map[string]any)
	if deviceView["status"] != "revoked" || deviceView["online"] != false {
		t.Fatalf("revoked device view = %v", deviceView)
	}

	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId:     []byte(gateway),
		NetworkUid: 100,
	})
	if oerr != nil || len(syncResp.Clients) != 0 {
		t.Fatalf("revoked device still synced: %+v, %v", syncResp, oerr)
	}

	code, _ = doJSON(t, adminClient, http.MethodDelete,
		srv.URL+"/v1/users/"+itoa(alice.ID)+"/devices/"+itoa(device.ID), "")
	if code != http.StatusNotFound {
		t.Fatalf("revoke again = %d, want 404", code)
	}
}
