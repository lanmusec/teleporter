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

func TestOverlayACLRoutes(t *testing.T) {
	env := newAuthedEnv(t)
	if err := env.st.CreateNetwork(context.Background(), store.Network{
		ID: "acl-net", Name: "ACL", OwnerUserID: env.user.ID,
	}); err != nil {
		t.Fatal(err)
	}
	network, err := env.st.GetNetworkByID(context.Background(), "acl-net")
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
	gateway := peer.ID("gateway-acl")
	if _, oerr := controller.RegisterGateway(gateway, &protocol.OverlayGatewayRegisterRequest{
		PeerId:             []byte(gateway),
		NetworkUid:         network.UID,
		RelayAddrs:         []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
		RealPrefixes:       []string{"192.168.31.0/24"},
		OverlayEnabled:     true,
		AllowedRealTargets: []string{"192.168.31.80"},
	}); oerr != nil {
		t.Fatalf("RegisterGateway: %v", oerr)
	}

	h, err := Handler(Options{
		Store:      env.st,
		Log:        discardLogger(),
		Auth:       AuthConfig{},
		PeerID:     "test-peer",
		OverlayACL: controller,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	admin, _ := loginAs(t, srv, "admin", testPassword)
	url := srv.URL + "/v1/networks/acl-net/overlay-acl"

	body := `{"rules":[
		{"dest_prefix":"10.241.0.80/32","src_prefix":"10.240.0.1/32","protocol":"tcp","ports":"443","action":"allow","priority":7,"not_before":1,"not_after":4102444800},
		{"dest_prefix":"10.241.0.80/32","src_prefix":"10.240.0.1/32","protocol":"tcp","ports":"22","action":"deny","enabled":true}
	]}`
	code, resp := doJSON(t, admin, http.MethodPut, url, body)
	if code != http.StatusOK {
		t.Fatalf("put overlay acl = %d %v", code, resp)
	}
	rules, _ := resp["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("saved rules = %v", resp)
	}
	first := rules[0].(map[string]any)
	if first["enabled"] != true || first["id"].(float64) == 0 || first["priority"].(float64) != 7 ||
		first["not_before"].(float64) != 1 || first["not_after"].(float64) != 4102444800 {
		t.Fatalf("saved rule view = %v", first)
	}
	revision := resp["revision"].(float64)
	if revision <= 1 {
		t.Fatalf("revision = %v", revision)
	}

	code, resp = doJSON(t, admin, http.MethodGet, url, "")
	if code != http.StatusOK || len(resp["rules"].([]any)) != 2 ||
		resp["revision"].(float64) != revision {
		t.Fatalf("get overlay acl = %d %v", code, resp)
	}

	syncResp, oerr := controller.GatewaySync(gateway, &protocol.OverlayGatewaySyncRequest{
		PeerId: []byte(gateway), NetworkUid: network.UID,
	})
	if oerr != nil {
		t.Fatalf("GatewaySync: %v", oerr)
	}
	hasAuto, hasAllow, hasDeny := false, false, false
	for _, rule := range syncResp.Acl {
		switch {
		case rule.GetDestPrefix() == "10.241.0.80/32" && rule.GetProtocol() == "any":
			hasAuto = true
		case rule.GetDestPrefix() == "10.241.0.80/32" && rule.GetPorts() == "443" && rule.GetAction() == "allow":
			hasAllow = true
		case rule.GetDestPrefix() == "10.241.0.80/32" && rule.GetPorts() == "22" && rule.GetAction() == "deny":
			hasDeny = true
		}
	}
	if hasAuto || !hasAllow || !hasDeny {
		t.Fatalf("gateway ACL = %+v", syncResp.Acl)
	}

	before := controller.Revision()
	code, _ = doJSON(t, admin, http.MethodPut, url,
		`{"rules":[{"dest_prefix":"10.241.0.80/32","protocol":"sctp","action":"allow"}]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid overlay acl = %d, want 400", code)
	}
	if controller.Revision() != before {
		t.Fatal("invalid ACL bumped revision")
	}

	code, resp = doJSON(t, admin, http.MethodPut, url, `{"rules":[]}`)
	if code != http.StatusOK || len(resp["rules"].([]any)) != 0 {
		t.Fatalf("clear overlay acl = %d %v", code, resp)
	}
}
