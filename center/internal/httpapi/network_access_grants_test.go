package httpapi

import (
	"context"
	"fmt"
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

func TestOverlayAccessGrantRoutes(t *testing.T) {
	env := newAuthedEnv(t)
	member := mustCreateUser(t, env.st, "grant-member", store.UserRoleUser)
	for _, network := range []store.Network{
		{ID: "grant-net", Name: "Access grants", OwnerUserID: env.user.ID},
		{ID: "grant-no-gw", Name: "No gateway", OwnerUserID: env.user.ID},
	} {
		if err := env.st.CreateNetwork(context.Background(), network); err != nil {
			t.Fatal(err)
		}
	}
	network, err := env.st.GetNetworkByID(context.Background(), "grant-net")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.AddNetworkMember(context.Background(), network.UID, member.ID, env.user.ID); err != nil {
		t.Fatal(err)
	}
	noGatewayNetwork, err := env.st.GetNetworkByID(context.Background(), "grant-no-gw")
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
	controller, err := overlayapi.New(overlayapi.Options{Pools: pools, RenewInterval: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	gateway := peer.ID("gateway-grant-http")
	registered, oerr := controller.RegisterGateway(gateway, &protocol.OverlayGatewayRegisterRequest{
		PeerId:         []byte(gateway),
		NetworkUid:     network.UID,
		RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:   []string{"192.168.31.0/24"},
		OverlayEnabled: true,
	})
	if oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}
	mapped, err := overlay.MapAddr(
		netip.MustParseAddr("192.168.31.90"),
		netip.MustParsePrefix("192.168.31.0/24"),
		netip.MustParsePrefix(registered.Prefixes[0].VirtualPrefix),
	)
	if err != nil {
		t.Fatalf("MapAddr: %v", err)
	}
	expectedVirtual := netip.PrefixFrom(mapped, 32).String()
	if _, oerr := controller.Join(overlayapi.Identity{
		DeviceID: 42, UserID: env.user.ID, PeerID: peer.ID("grant-client"), Networks: []uint64{network.UID},
	}, &protocol.OverlayJoinRequest{Networks: []uint64{network.UID}}); oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}

	if err := env.st.PutKnownPeer(context.Background(), store.KnownPeer{
		PeerID: gateway.String(), NetworkUID: network.UID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.SetGatewayDisplayName(
		context.Background(), network.UID, gateway.String(), "Grant Gateway"); err != nil {
		t.Fatal(err)
	}

	h, err := Handler(Options{
		Store:               env.st,
		Log:                 discardLogger(),
		Auth:                AuthConfig{},
		PeerID:              "test-peer",
		OverlayAccessGrants: controller,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	admin, _ := loginAs(t, srv, "admin", testPassword)
	readOnly, _ := loginAs(t, srv, "grant-member", testPassword)
	url := srv.URL + "/v1/networks/grant-net/access-grants"

	body := fmt.Sprintf(`{"access_grants":[{
		"name":"file-server",
		"real_prefix":"192.168.31.90/32",
		"allowed_user_ids":[%d],
		"permissions":[{"protocol":"tcp","ports":"443"},{"protocol":"icmp"}],
		"enabled":true
	}]}`, env.user.ID)
	code, resp := doJSON(t, admin, http.MethodPut, url, body)
	if code != http.StatusOK {
		t.Fatalf("put access grants = %d %v", code, resp)
	}
	grants, _ := resp["access_grants"].([]any)
	if len(grants) != 1 {
		t.Fatalf("saved access grants = %v", resp)
	}
	view := grants[0].(map[string]any)
	virtual := view["virtual_prefix"].(string)
	if virtual != expectedVirtual || view["id"].(float64) == 0 || view["name"] != "file-server" ||
		view["gateway_display_name"] != "Grant Gateway" {
		t.Fatalf("saved access grant view = %v, want virtual %s", view, expectedVirtual)
	}
	revision := resp["revision"].(float64)
	if revision <= 1 {
		t.Fatalf("revision = %v", revision)
	}

	code, resp = doJSON(t, admin, http.MethodGet, url, "")
	if code != http.StatusOK || len(resp["access_grants"].([]any)) != 1 ||
		resp["revision"].(float64) != revision ||
		resp["access_grants"].([]any)[0].(map[string]any)["gateway_display_name"] != "Grant Gateway" {
		t.Fatalf("get access grants = %d %v", code, resp)
	}
	code, _ = doJSON(t, readOnly, http.MethodGet, url, "")
	if code != http.StatusOK {
		t.Fatalf("member get access grants = %d, want 200", code)
	}
	code, _ = doJSON(t, readOnly, http.MethodPut, url, body)
	if code != http.StatusForbidden {
		t.Fatalf("member put access grants = %d, want 403", code)
	}

	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: network.UID,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	var gotRules int
	for _, rule := range syncResp.GetAcl() {
		if rule.GetDestPrefix() != virtual {
			continue
		}
		gotRules++
		if len(rule.GetDeviceIds()) != 1 || rule.GetDeviceIds()[0] != 42 || rule.GetAction() != "allow" {
			t.Fatalf("access grant ACL rule = %+v", rule)
		}
	}
	if gotRules != 2 {
		t.Fatalf("access grant ACL rules = %d, want 2 (%+v)", gotRules, syncResp.GetAcl())
	}

	before := controller.Revision()
	code, resp = doJSON(t, admin, http.MethodPut, url,
		`{"access_grants":[{"name":"file-server","real_prefix":"192.168.31.90/32","allowed_user_ids":[999],"permissions":[{"protocol":"icmp"}],"enabled":true}]}`)
	if code != http.StatusBadRequest || resp["error"] != "invalid_user" {
		t.Fatalf("invalid user access grant = %d %v", code, resp)
	}
	if controller.Revision() != before {
		t.Fatal("invalid access grant bumped revision")
	}
	code, resp = doJSON(t, admin, http.MethodPut, url,
		`{"access_grants":[{"real_prefix":"192.168.31.90/32","allowed_user_ids":[`+fmt.Sprint(env.user.ID)+`],"permissions":[{"protocol":"icmp"}],"enabled":true}]}`)
	if code != http.StatusBadRequest || resp["error"] != "invalid_access_grant" {
		t.Fatalf("access grant without name = %d %v", code, resp)
	}
	code, resp = doJSON(t, admin, http.MethodPut, url,
		`{"access_grants":[{"name":"file-server","real_prefix":"192.168.31.0/24","allowed_user_ids":[`+fmt.Sprint(env.user.ID)+`],"permissions":[{"protocol":"icmp"}],"enabled":true}]}`)
	if code != http.StatusBadRequest || resp["error"] != "invalid_access_grant" {
		t.Fatalf("cidr access grant = %d %v", code, resp)
	}

	// The old route and body shape are gone, not aliased.
	code, _ = doJSON(t, admin, http.MethodGet, srv.URL+"/v1/networks/grant-net/targets", "")
	if code != http.StatusNotFound {
		t.Fatalf("legacy targets route = %d, want 404", code)
	}
	code, resp = doJSON(t, admin, http.MethodPut, url,
		`{"targets":[{"name":"file-server","real_prefix":"192.168.31.90/32","allowed_user_ids":[`+fmt.Sprint(env.user.ID)+`]}]}`)
	if code != http.StatusBadRequest || resp["error"] != "invalid_json" {
		t.Fatalf("legacy targets body = %d %v", code, resp)
	}

	noGatewayURL := srv.URL + "/v1/networks/grant-no-gw/access-grants"
	code, resp = doJSON(t, admin, http.MethodPut, noGatewayURL, body)
	if code != http.StatusConflict || resp["error"] != "gateway_mapping_unavailable" {
		t.Fatalf("no gateway access grant = %d %v (network %d)", code, resp, noGatewayNetwork.UID)
	}
}
