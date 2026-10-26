package httpapi

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
	protocol "github.com/lanmusec/teleporter/proto"
)

func httpTestPeerID(t *testing.T) peer.ID {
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

func TestNetworkOverlayMultiSiteModesAndCapabilities(t *testing.T) {
	env := newAuthedEnv(t)
	if err := env.st.CreateNetwork(context.Background(), store.Network{
		ID: "multi-overlay", Name: "Multi", OwnerUserID: env.user.ID,
	}); err != nil {
		t.Fatal(err)
	}
	network, err := env.st.GetNetworkByID(context.Background(), "multi-overlay")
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
	gwA := httpTestPeerID(t)
	gwB := httpTestPeerID(t)
	for _, gateway := range []struct {
		peer peer.ID
		name string
		caps []string
	}{
		{gwA, "shanghai", []string{protocol.CapabilitySiteMeshV1, protocol.CapabilityTargetRealV1}},
		{gwB, "beijing", []string{protocol.CapabilitySiteMeshV1}},
	} {
		if _, oerr := controller.RegisterGateway(gateway.peer, &protocol.OverlayGatewayRegisterRequest{
			PeerId:         []byte(gateway.peer),
			NetworkUid:     network.UID,
			Region:         gateway.name,
			RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
			RealPrefixes:   []string{"192.168.31.0/24"},
			OverlayEnabled: true,
			Capabilities:   gateway.caps,
		}); oerr != nil {
			t.Fatalf("RegisterGateway %s: %v", gateway.name, oerr)
		}
	}

	h, err := Handler(Options{
		Store:            env.st,
		Log:              discardLogger(),
		Auth:             AuthConfig{},
		PeerID:           "test-peer",
		OverlayInspector: controller,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	admin, _ := loginAs(t, srv, "admin", testPassword)
	code, body := doJSON(t, admin, http.MethodGet,
		srv.URL+"/v1/networks/multi-overlay/overlay", "")
	if code != http.StatusOK {
		t.Fatalf("get overlay = %d %v", code, body)
	}
	gateways, ok := body["gateways"].([]any)
	if !ok || len(gateways) != 2 {
		t.Fatalf("gateways = %#v", body["gateways"])
	}
	groups := make(map[string]struct{})
	for _, raw := range gateways {
		gateway := raw.(map[string]any)
		mapping := gateway["mappings"].([]any)[0].(map[string]any)
		if mapping["mode"] != "virtual" {
			t.Fatalf("mapping mode = %v", mapping)
		}
		group, _ := mapping["conflict_group"].(string)
		if group == "" {
			t.Fatalf("mapping conflict_group = %v", mapping)
		}
		groups[group] = struct{}{}
		if gateway["capabilities"] == nil {
			t.Fatalf("gateway capabilities missing: %v", gateway)
		}
	}
	if len(groups) != 1 {
		t.Fatalf("conflict groups = %+v", groups)
	}
}

func TestOverlayTargetRoutesMultiSite(t *testing.T) {
	env := newAuthedEnv(t)
	if err := env.st.CreateNetwork(context.Background(), store.Network{
		ID: "multi-target", Name: "Multi target", OwnerUserID: env.user.ID,
	}); err != nil {
		t.Fatal(err)
	}
	network, err := env.st.GetNetworkByID(context.Background(), "multi-target")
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
	gwA := httpTestPeerID(t)
	gwB := httpTestPeerID(t)
	for _, gateway := range []struct {
		peer peer.ID
		name string
	}{
		{gwA, "shanghai"},
		{gwB, "beijing"},
	} {
		if _, oerr := controller.RegisterGateway(gateway.peer, &protocol.OverlayGatewayRegisterRequest{
			PeerId:         []byte(gateway.peer),
			NetworkUid:     network.UID,
			Region:         gateway.name,
			RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
			RealPrefixes:   []string{"192.168.31.0/24"},
			OverlayEnabled: true,
		}); oerr != nil {
			t.Fatalf("RegisterGateway %s: %v", gateway.name, oerr)
		}
	}
	if _, oerr := controller.Join(overlayapi.Identity{
		DeviceID: 42, UserID: env.user.ID, PeerID: httpTestPeerID(t), Networks: []uint64{network.UID},
	}, &protocol.OverlayJoinRequest{Networks: []uint64{network.UID}}); oerr != nil {
		t.Fatalf("Join: %v", oerr)
	}

	h, err := Handler(Options{
		Store:          env.st,
		Log:            discardLogger(),
		Auth:           AuthConfig{},
		PeerID:         "test-peer",
		OverlayTargets: controller,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	admin, _ := loginAs(t, srv, "admin", testPassword)
	url := srv.URL + "/v1/networks/multi-target/targets"

	body := fmt.Sprintf(`{"targets":[
		{"name":"a-nas","real_prefix":"192.168.31.10/32","gateway_peer_id":%q,
		 "allowed_user_ids":[%d],"permissions":[{"protocol":"tcp","ports":"443"}],"enabled":true},
		{"name":"b-nas","real_prefix":"192.168.31.10/32","gateway_peer_id":%q,
		 "allowed_user_ids":[%d],"permissions":[{"protocol":"tcp","ports":"443"}],"enabled":true}
	]}`, gwA.String(), env.user.ID, gwB.String(), env.user.ID)
	code, resp := doJSON(t, admin, http.MethodPut, url, body)
	if code != http.StatusOK {
		t.Fatalf("put multi-site targets = %d %v", code, resp)
	}
	targets := resp["targets"].([]any)
	if len(targets) != 2 {
		t.Fatalf("targets = %v", resp)
	}
	owners := map[string]string{}
	virtuals := map[string]string{}
	for _, raw := range targets {
		target := raw.(map[string]any)
		owners[target["name"].(string)] = target["gateway_peer_id"].(string)
		virtuals[target["name"].(string)] = target["virtual_prefix"].(string)
		if target["site_online"] != true || target["conflict"] != true ||
			target["recommended_mode"] != "virtual" || target["region"] == nil {
			t.Fatalf("target view = %v", target)
		}
	}
	if owners["a-nas"] != gwA.String() || owners["b-nas"] != gwB.String() {
		t.Fatalf("owners = %+v", owners)
	}
	if virtuals["a-nas"] == "" || virtuals["a-nas"] == virtuals["b-nas"] {
		t.Fatalf("virtual addresses = %+v", virtuals)
	}

	ambiguous := fmt.Sprintf(`{"targets":[{"name":"ambiguous","real_prefix":"192.168.31.10/32",
		"allowed_user_ids":[%d],"permissions":[{"protocol":"tcp","ports":"443"}],"enabled":true}]}`, env.user.ID)
	code, resp = doJSON(t, admin, http.MethodPut, url, ambiguous)
	if code != http.StatusConflict || resp["error"] != "target_gateway_ambiguous" {
		t.Fatalf("ambiguous target = %d %v", code, resp)
	}
	code, resp = doJSON(t, admin, http.MethodPut, url,
		`{"targets":[{"name":"bad","real_prefix":"192.168.31.10/32","gateway_peer_id":"not-a-peer",
		"allowed_user_ids":[`+fmt.Sprint(env.user.ID)+`],"permissions":[{"protocol":"tcp","ports":"443"}],"enabled":true}]}`)
	if code != http.StatusBadRequest || resp["error"] != "invalid_target" {
		t.Fatalf("invalid owner = %d %v", code, resp)
	}

	// A failed replacement must not modify the stored targets.
	code, resp = doJSON(t, admin, http.MethodGet, url, "")
	if code != http.StatusOK || len(resp["targets"].([]any)) != 2 {
		t.Fatalf("targets after failed writes = %d %v", code, resp)
	}
}
