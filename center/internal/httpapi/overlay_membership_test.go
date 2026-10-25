package httpapi

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
	protocol "github.com/lanmusec/teleporter/proto"
)

type overlayMembershipFixture struct {
	env          *authedEnv
	network      store.Network
	alice        store.User
	device       store.ClientDevice
	controller   *overlayapi.Controller
	server       string
	admin        *http.Client
	member       *http.Client
	gatewayPeer  peer.ID
	gatewayUID   uint64
	clientPeerID peer.ID
}

func newOverlayMembershipFixture(t *testing.T) *overlayMembershipFixture {
	t.Helper()
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice-member", store.UserRoleUser)
	if err := env.st.CreateNetwork(context.Background(), store.Network{
		ID: "member-net", Name: "Member", OwnerUserID: env.user.ID,
	}); err != nil {
		t.Fatal(err)
	}
	network, err := env.st.GetNetworkByID(context.Background(), "member-net")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.AddNetworkMember(context.Background(), network.UID, alice.ID, env.user.ID); err != nil {
		t.Fatal(err)
	}
	device, err := env.st.CreateClientDevice(context.Background(), store.ClientDevice{
		UserID: alice.ID, PeerID: "member-device-peer", Name: "laptop", Platform: "linux",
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
	controller, err := overlayapi.New(overlayapi.Options{
		Pools:         pools,
		RenewInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	gatewayPeer := peer.ID("gateway-member")
	if _, oerr := controller.RegisterGateway(gatewayPeer, &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(gatewayPeer),
		NetworkUid:     network.UID,
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"192.168.31.0/24"},
		OverlayEnabled: true,
	}); oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}
	clientPeerID := peer.ID("member-client-peer")
	if _, oerr := controller.Join(overlayapi.Identity{
		DeviceID: device.ID, PeerID: clientPeerID, Networks: []uint64{network.UID},
	}, &protocol.OverlayJoinRequest{Networks: []uint64{network.UID}}); oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}

	h, err := Handler(Options{
		Store:             env.st,
		Log:               discardLogger(),
		Auth:              AuthConfig{},
		PeerID:            "test-peer",
		OverlayMembership: controller,
		OverlayInspector:  controller,
		OverlayRevoker:    controller,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	admin, _ := loginAs(t, srv, "admin", testPassword)
	member, _ := loginAs(t, srv, "alice-member", testPassword)
	return &overlayMembershipFixture{
		env: env, network: network, alice: alice, device: device,
		controller: controller, server: srv.URL, admin: admin, member: member,
		gatewayPeer: gatewayPeer, gatewayUID: network.UID,
		clientPeerID: clientPeerID,
	}
}

func TestMemberRemovalReleasesOverlayBinding(t *testing.T) {
	f := newOverlayMembershipFixture(t)
	code, body := doJSON(t, f.admin, http.MethodDelete,
		f.server+"/v1/networks/member-net/members/"+itoa(f.alice.ID), "")
	if code != http.StatusOK {
		t.Fatalf("remove member = %d %v", code, body)
	}
	if body["overlay_released"].(float64) != 1 {
		t.Fatalf("overlay_released = %v", body["overlay_released"])
	}
	if _, _, ok := f.controller.ClientBinding(f.device.ID); ok {
		t.Fatal("overlay binding survived member removal")
	}
	syncResp, oerr := f.controller.GatewaySync(f.gatewayPeer, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(f.gatewayPeer), NetworkUid: f.gatewayUID,
	})
	if oerr != nil || len(syncResp.Clients) != 0 {
		t.Fatalf("gateway still syncs removed member: %+v, %v", syncResp, oerr)
	}
}

func TestNetworkDeletionReleasesOverlayState(t *testing.T) {
	f := newOverlayMembershipFixture(t)
	code, body := doJSON(t, f.admin, http.MethodDelete,
		f.server+"/v1/networks/member-net", "")
	if code != http.StatusOK {
		t.Fatalf("delete network = %d %v", code, body)
	}
	if body["overlay_clients"].(float64) != 1 || body["overlay_gateway"] != true {
		t.Fatalf("overlay release response = %v", body)
	}
	if _, _, ok := f.controller.ClientBinding(f.device.ID); ok {
		t.Fatal("overlay binding survived network deletion")
	}
	if _, oerr := f.controller.GatewaySync(f.gatewayPeer, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(f.gatewayPeer), NetworkUid: f.gatewayUID,
	}); oerr == nil {
		t.Fatal("removed gateway still synced")
	}
}

func TestNodeRevokeRemovesOverlayGateway(t *testing.T) {
	f := newOverlayMembershipFixture(t)
	if _, err := f.env.st.PutNode(context.Background(), store.Node{
		PeerID: f.gatewayPeer.String(), NetworkUID: f.gatewayUID,
		Addrs: []string{"/ip4/127.0.0.1/udp/4001/quic-v1"},
	}); err != nil {
		t.Fatalf("PutNode: %v", err)
	}
	code, body := doJSON(t, f.admin, http.MethodPost,
		f.server+"/v1/networks/member-net/nodes/"+f.gatewayPeer.String()+"/revoke", "")
	if code != http.StatusOK {
		t.Fatalf("revoke node = %d %v", code, body)
	}
	if body["overlay_gateway"] != true {
		t.Fatalf("overlay_gateway = %v", body["overlay_gateway"])
	}
	if _, oerr := f.controller.GatewaySync(f.gatewayPeer, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(f.gatewayPeer), NetworkUid: f.gatewayUID,
	}); oerr == nil {
		t.Fatal("revoked gateway still synced")
	}
	if _, _, ok := f.controller.ClientBinding(f.device.ID); !ok {
		t.Fatal("node revoke dropped a client binding")
	}
}

func TestUserDisableReleasesOverlayBinding(t *testing.T) {
	f := newOverlayMembershipFixture(t)
	url := f.server + "/v1/users/" + itoa(f.alice.ID) + "/disabled"
	code, body := doJSON(t, f.admin, http.MethodPut, url, `{"disabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("disable user = %d %v", code, body)
	}
	if body["overlay_released"].(float64) != 1 {
		t.Fatalf("overlay_released = %v", body["overlay_released"])
	}
	if _, _, ok := f.controller.ClientBinding(f.device.ID); ok {
		t.Fatal("overlay binding survived user disable")
	}
	code, body = doJSON(t, f.admin, http.MethodPut, url, `{"disabled":false}`)
	if code != http.StatusOK {
		t.Fatalf("enable user = %d %v", code, body)
	}
	if body["overlay_released"].(float64) != 0 {
		t.Fatalf("enable released = %v", body["overlay_released"])
	}
}
