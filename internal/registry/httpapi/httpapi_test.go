package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
	"github.com/lanmusec/teleporter/internal/version"
)

func TestHandler(t *testing.T) {
	st, _, team := seedOwnerStore(t)
	ctx := context.Background()
	if err := st.CreateNetwork(ctx, store.Network{ID: "main", Name: "主网", TeamID: team.ID}); err != nil {
		t.Fatal(err)
	}
	mainNet, err := st.GetNetworkByTeamAndID(ctx, team.ID, "main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutNode(ctx, store.Node{
		PeerID:           "peerA",
		NetworkUID:       mainNet.UID,
		Addrs:            []string{"/ip4/127.0.0.1/udp/14001/quic-v1"},
		ReachableSubnets: []string{"192.168.1.0/24"},
		Vnets:            []store.Vnet{{RealSubnet: "192.168.1.0/24", Cidr: "10.240.0.0/24", GatewayVIP: "10.240.0.1"}},
		LastSeen:         time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, st, AuthConfig{Mode: ModePrivate})
	client, _ := loginAs(t, srv, "admin", testPassword)

	// healthz 公开（无需会话）。
	code, body := doJSON(t, http.DefaultClient, http.MethodGet, srv.URL+"/v1/healthz", "")
	if code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("healthz = %d %v", code, body)
	}
	if body["version"] != version.Version {
		t.Fatalf("healthz version = %v, want %q", body["version"], version.Version)
	}
	if body["peer_id"] != "test-peer" {
		t.Fatalf("healthz peer_id = %v", body["peer_id"])
	}
	if eps, ok := body["enroll_endpoints"].([]any); !ok || eps == nil || len(eps) != 0 {
		t.Fatalf("healthz enroll_endpoints = %#v", body["enroll_endpoints"])
	}

	code, body = doJSON(t, client, http.MethodGet, srv.URL+"/v1/networks/main/nodes", "")
	if code != http.StatusOK {
		t.Fatalf("nodes status = %d", code)
	}
	if nodes, _ := body["nodes"].([]any); len(nodes) != 1 {
		t.Fatalf("nodes = %v", body["nodes"])
	}
	code, body = doJSON(t, client, http.MethodGet, srv.URL+"/v1/networks/main/routes", "")
	if code != http.StatusOK {
		t.Fatalf("routes status = %d", code)
	}
	if routes, _ := body["routes"].([]any); len(routes) != 1 {
		t.Fatalf("routes = %v", body["routes"])
	}

	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/nodes", ""); code != http.StatusNotFound {
		t.Fatalf("legacy /v1/nodes = %d, want 404", code)
	}
}

func TestHealthzEnrollEndpoints(t *testing.T) {
	h, err := Handler(Options{
		Store:           store.NewMem(),
		Log:             discardLogger(),
		PeerID:          "peer-x",
		EnrollEndpoints: []string{"/ip4/203.0.113.20/udp/4001/quic-v1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "/v1/healthz", nil)
	rec := &httptestRecorder{}
	h.ServeHTTP(rec, req)
	if rec.code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.code)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.body, &body)
	if eps, ok := body["enroll_endpoints"].([]any); !ok || len(eps) != 1 || eps[0] != "/ip4/203.0.113.20/udp/4001/quic-v1" {
		t.Fatalf("healthz enroll_endpoints = %#v", body["enroll_endpoints"])
	}
}

func TestACLEndpoints(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "main", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	post := func(ruleJSON string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks/main/acl", ruleJSON)
	}
	code, body := post(`{"source_vnet":"10.240.1.0/24","dest_vnet":"10.240.2.0/24","protocol":"tcp","ports":"80,443"}`)
	if code != http.StatusOK {
		t.Fatalf("create status = %d, body = %v", code, body)
	}
	rule := body["rule"].(map[string]any)
	id := int(rule["id"].(float64))
	if id == 0 || rule["source_vnet"] != "10.240.1.0/24" {
		t.Fatalf("created rule = %v", rule)
	}
	if code, _ := post(`{"source_vnet":"bad","dest_vnet":"10.240.2.0/24","protocol":"tcp"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid create status = %d", code)
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/networks/main/acl", "")
	if code != http.StatusOK {
		t.Fatalf("list status = %d", code)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("rules = %v", body["rules"])
	}
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/networks/main/acl/1", ""); code != http.StatusOK {
		t.Fatalf("delete status = %d", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/networks/main/acl/1", ""); code != http.StatusNotFound {
		t.Fatalf("double delete status = %d, want 404", code)
	}
}

func TestACLTrustEndpoint(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "main", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	post := func(body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks/main/acl/trust", body)
	}
	code, body := post(`{"vnet_a":"10.240.1.0/24","vnet_b":"10.240.2.0/24"}`)
	if code != http.StatusOK {
		t.Fatalf("trust status = %d, body = %v", code, body)
	}
	rules, _ := body["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("trust rules = %v", body["rules"])
	}
	r0 := rules[0].(map[string]any)
	r1 := rules[1].(map[string]any)
	if r0["source_vnet"] != "10.240.1.0/24" || r0["dest_vnet"] != "10.240.2.0/24" || r0["protocol"] != "any" {
		t.Fatalf("forward rule = %v", r0)
	}
	if r1["source_vnet"] != "10.240.2.0/24" || r1["dest_vnet"] != "10.240.1.0/24" {
		t.Fatalf("reverse rule = %v", r1)
	}
	code, body = post(`{"vnet_a":"*","vnet_b":"*","protocol":"icmp"}`)
	if code != http.StatusOK {
		t.Fatalf("wildcard trust status = %d", code)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("wildcard trust rules = %v", body["rules"])
	} else if r := rules[0].(map[string]any); r["source_vnet"] != "*" || r["dest_vnet"] != "*" {
		t.Fatalf("wildcard rule = %v", r)
	}
	if code, _ := post(`{"vnet_a":"bad","vnet_b":"10.240.2.0/24"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid trust status = %d", code)
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/networks/main/acl", "")
	if code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 3 {
		t.Fatalf("total rules = %v", body["rules"])
	}
}

func TestNetworksAPI(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}

	if code, body := do(http.MethodPost, "/v1/networks", `{"id":"net-a","name":"厂区A"}`); code != http.StatusOK {
		t.Fatalf("create = %d %v", code, body)
	}
	if code, _ := do(http.MethodPost, "/v1/networks", `{"id":"net-a","name":"厂区A"}`); code != http.StatusConflict {
		t.Fatalf("duplicate create = %d, want 409", code)
	}
	if code, _ := do(http.MethodPost, "/v1/networks", `{"id":"Bad ID"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid id = %d, want 400", code)
	}
	if code, _ := do(http.MethodPost, "/v1/networks", `{}`); code != http.StatusBadRequest {
		t.Fatalf("missing id = %d, want 400", code)
	}
	if code, _ := do(http.MethodGet, "/v1/vnet-pool", ""); code != http.StatusNotFound {
		t.Fatalf("vnet-pool = %d, want 404", code)
	}
	if code, _ := do(http.MethodPut, "/v1/networks/net-a/segment", `{"vnet_segment":"10.240.0.0/20"}`); code != http.StatusNotFound {
		t.Fatalf("segment endpoint = %d, want 404", code)
	}

	code, body := do(http.MethodGet, "/v1/networks", "")
	if code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if nets, _ := body["networks"].([]any); len(nets) != 1 {
		t.Fatalf("networks = %v", body["networks"])
	} else if n0 := nets[0].(map[string]any); n0["id"] != "net-a" || n0["nodes"].(float64) != 0 {
		t.Fatalf("network view = %v", n0)
	}

	if code, _ := do(http.MethodPost, "/v1/networks", `{"id":"net-b"}`); code != http.StatusOK {
		t.Fatalf("create net-b = %d", code)
	}
	code, body = do(http.MethodPost, "/v1/networks/net-a/acl/trust", `{"vnet_a":"*","vnet_b":"*"}`)
	if code != http.StatusOK {
		t.Fatalf("trust in net-a = %d %v", code, body)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("net-a trust rules = %v", body["rules"])
	} else if r := rules[0].(map[string]any); r["network_uid"].(float64) == 0 {
		t.Fatalf("rule network_uid = %v", r["network_uid"])
	}
	code, body = do(http.MethodGet, "/v1/networks/net-b/acl", "")
	if code != http.StatusOK {
		t.Fatalf("net-b acl = %d", code)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 0 {
		t.Fatalf("net-b must not see net-a rules: %v", body["rules"])
	}

	code, body = do(http.MethodPost, "/v1/networks/net-b/acl", `{"source_vnet":"*","dest_vnet":"*","protocol":"icmp"}`)
	if code != http.StatusOK {
		t.Fatalf("net-b acl = %d", code)
	}
	bRuleID := int(body["rule"].(map[string]any)["id"].(float64))
	if code, _ := do(http.MethodDelete, "/v1/networks/net-a/acl/"+strconv.Itoa(bRuleID), ""); code != http.StatusNotFound {
		t.Fatalf("cross-network delete = %d, want 404", code)
	}
	if code, _ := do(http.MethodDelete, "/v1/networks/net-b/acl/"+strconv.Itoa(bRuleID), ""); code != http.StatusOK {
		t.Fatalf("net-b delete = %d, want 200", code)
	}

	if code, _ := do(http.MethodGet, "/v1/networks/ghost/nodes", ""); code != http.StatusNotFound {
		t.Fatalf("nested unknown network = %d, want 404", code)
	}
	if code, _ := do(http.MethodDelete, "/v1/networks/net-a", ""); code != http.StatusOK {
		t.Fatalf("delete net-a = %d, want 200", code)
	}
	if code, _ := do(http.MethodDelete, "/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("delete again = %d, want 404", code)
	}

	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "net-x", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	netX, err := env.st.GetNetworkByTeamAndID(context.Background(), env.team.ID, "net-x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.PutNode(context.Background(), store.Node{PeerID: "p-x", NetworkUID: netX.UID, LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if code, _ := do(http.MethodDelete, "/v1/networks/net-x", ""); code != http.StatusConflict {
		t.Fatalf("delete non-empty = %d, want 409", code)
	}
}

func TestConfigAPI(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	ctx := context.Background()
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "net-a", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "net-b", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	netA, err := env.st.GetNetworkByTeamAndID(ctx, env.team.ID, "net-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-1", NetworkUID: netA.UID, FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}

	code, body := do(http.MethodGet, "/v1/networks/net-a/config", "")
	if code != http.StatusOK {
		t.Fatalf("get network config = %d", code)
	}
	cfg := body["config"].(map[string]any)
	if cfg["renew_interval_sec"].(float64) != 20 || cfg["tun_mtu"].(float64) != 1350 ||
		cfg["mss_clamp"] != true || cfg["datapath_enabled"] != true || body["config_revision"].(float64) != 0 {
		t.Fatalf("种子配置 = %v", body)
	}
	if code, _ := do(http.MethodGet, "/v1/networks/ghost/config", ""); code != http.StatusNotFound {
		t.Fatalf("ghost config = %d, want 404", code)
	}

	bad := []string{
		`{"renew_interval_sec":0,"tun_mtu":1400,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":1}`,
		`{"renew_interval_sec":5,"tun_mtu":100,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":1}`,
		`{"renew_interval_sec":5,"tun_mtu":1400,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":1,"reachable_subnets":["nope"]}`,
	}
	for _, b := range bad {
		if code, _ := do(http.MethodPut, "/v1/networks/net-a/config", b); code != http.StatusBadRequest {
			t.Fatalf("invalid config %s = %d, want 400", b, code)
		}
	}
	valid := `{"renew_interval_sec":5,"tun_mtu":1400,"mss_clamp":false,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}`
	code, body = do(http.MethodPut, "/v1/networks/net-a/config", valid)
	if code != http.StatusOK || body["config_revision"].(float64) != 1 {
		t.Fatalf("put network config = %d %v", code, body)
	}
	if code, _ := do(http.MethodPut, "/v1/networks/ghost/config", valid); code != http.StatusNotFound {
		t.Fatalf("put ghost config = %d, want 404", code)
	}

	code, body = do(http.MethodGet, "/v1/networks/net-a/nodes/peer-1/config", "")
	if code != http.StatusOK {
		t.Fatalf("get node config = %d", code)
	}
	eff := body["effective"].(map[string]any)
	if eff["renew_interval_sec"].(float64) != 5 || eff["tun_mtu"].(float64) != 1400 || eff["mss_clamp"] != false {
		t.Fatalf("effective = %v", eff)
	}
	if ov, _ := body["override"].(map[string]any); len(ov) != 0 {
		t.Fatalf("override 应为空: %v", ov)
	}
	if body["config_revision"].(float64) != 1 {
		t.Fatalf("config_revision = %v, want 1", body["config_revision"])
	}
	if code, _ := do(http.MethodGet, "/v1/networks/net-b/nodes/peer-1/config", ""); code != http.StatusNotFound {
		t.Fatalf("cross-network node config = %d, want 404", code)
	}
	if code, _ := do(http.MethodGet, "/v1/networks/net-a/nodes/ghost/config", ""); code != http.StatusNotFound {
		t.Fatalf("ghost node config = %d, want 404", code)
	}

	code, body = do(http.MethodPut, "/v1/networks/net-a/nodes/peer-1/config", `{"renew_interval_sec":33,"mss_clamp":true}`)
	if code != http.StatusOK || body["config_revision"].(float64) != 1 {
		t.Fatalf("put node config = %d %v", code, body)
	}
	if code, _ := do(http.MethodPut, "/v1/networks/net-a/nodes/peer-1/config", `{"tun_mtu":100}`); code != http.StatusBadRequest {
		t.Fatalf("invalid override = %d, want 400", code)
	}
	code, body = do(http.MethodGet, "/v1/networks/net-a/nodes/peer-1/config", "")
	eff = body["effective"].(map[string]any)
	if eff["renew_interval_sec"].(float64) != 33 || eff["mss_clamp"] != true || eff["tun_mtu"].(float64) != 1400 {
		t.Fatalf("effective after override = %v", eff)
	}
	if body["config_revision"].(float64) != 2 {
		t.Fatalf("config_revision after override = %v, want 2", body["config_revision"])
	}

	if _, err := env.st.PutNode(ctx, store.Node{PeerID: "peer-1", NetworkUID: netA.UID, LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	code, body = do(http.MethodGet, "/v1/networks/net-a/nodes", "")
	if code != http.StatusOK {
		t.Fatalf("nodes = %d", code)
	}
	nodes := body["nodes"].([]any)
	if len(nodes) != 1 || nodes[0].(map[string]any)["config_revision"].(float64) != 2 {
		t.Fatalf("nodes view = %v", body["nodes"])
	}
	if code, _ := do(http.MethodPost, "/v1/networks/net-a/nodes/peer-1/revoke", ""); code != http.StatusOK {
		t.Fatalf("revoke = %d", code)
	}
	if _, _, err := env.st.GetNodeConfig(ctx, "peer-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("node config after revoke = %v, want ErrNotFound", err)
	}

	code, body = do(http.MethodGet, "/v1/relays/config", "")
	if code != http.StatusOK || body["config"].(map[string]any)["region"] != "default" {
		t.Fatalf("relay config default = %d %v", code, body)
	}
	code, body = do(http.MethodPut, "/v1/relays/config", `{"region":"sh-1","max_reservations":8,"circuit_duration_sec":60,"circuit_data_bytes":1048576}`)
	if code != http.StatusOK {
		t.Fatalf("put relay config = %d %v", code, body)
	}
	code, body = do(http.MethodGet, "/v1/relays/config", "")
	rcfg := body["config"].(map[string]any)
	if rcfg["region"] != "sh-1" || rcfg["max_reservations"].(float64) != 8 {
		t.Fatalf("relay config = %v", rcfg)
	}
	if code, _ := do(http.MethodPut, "/v1/relays/config", `{"region":"","max_reservations":8,"circuit_duration_sec":60,"circuit_data_bytes":1}`); code != http.StatusBadRequest {
		t.Fatalf("invalid relay config = %d, want 400", code)
	}
}

func TestRelayConfigSaaSDisabled(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/relays/config", ""); code != http.StatusNotFound {
		t.Fatalf("saas GET relay config = %d, want 404", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/relays/config",
		`{"region":"x","max_reservations":1,"circuit_duration_sec":1,"circuit_data_bytes":1}`); code != http.StatusNotFound {
		t.Fatalf("saas PUT relay config = %d, want 404", code)
	}
	// 中继列表仍全局只读可见。
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/relays", ""); code != http.StatusOK {
		t.Fatalf("saas relays = %d, want 200", code)
	}
}

func TestRelaysEndpoint(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	if err := env.st.PutRelay(context.Background(), store.Relay{
		PeerID: "relayA", Addrs: []string{"/ip4/203.0.113.1/udp/4002/quic-v1"},
		Region: "cn", MaxReservations: 8, LastSeen: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/relays", "")
	if code != http.StatusOK {
		t.Fatalf("relays = %d", code)
	}
	relays, _ := body["relays"].([]any)
	if len(relays) != 1 {
		t.Fatalf("relays = %v", body["relays"])
	}
	if r0 := relays[0].(map[string]any); r0["peer_id"] != "relayA" || r0["region"] != "cn" {
		t.Fatalf("relay = %v", r0)
	}
}

func TestTokensAPI(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "net-a", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}

	if code, _ := do(http.MethodPost, "/v1/tokens", `{"ttl_sec":60,"uses":1}`); code != http.StatusBadRequest {
		t.Fatalf("missing network = %d, want 400", code)
	}
	if code, _ := do(http.MethodPost, "/v1/tokens", `{"network":"ghost","ttl_sec":60,"uses":1}`); code != http.StatusNotFound {
		t.Fatalf("unknown network = %d, want 404", code)
	}
	if code, _ := do(http.MethodPost, "/v1/tokens", `{"network":"net-a","ttl_sec":0,"uses":1}`); code != http.StatusBadRequest {
		t.Fatalf("ttl 0 = %d, want 400", code)
	}
	if code, _ := do(http.MethodPost, "/v1/tokens", `{"network":"net-a","ttl_sec":60,"uses":0}`); code != http.StatusBadRequest {
		t.Fatalf("uses 0 = %d, want 400", code)
	}

	code, body := do(http.MethodPost, "/v1/tokens", `{"network":"net-a","ttl_sec":3600,"uses":2}`)
	if code != http.StatusOK {
		t.Fatalf("create token = %d %v", code, body)
	}
	plain, _ := body["plaintext"].(string)
	if !strings.HasPrefix(plain, "ol-enr-") || len(plain) != len("ol-enr-")+48 {
		t.Fatalf("plaintext = %q", plain)
	}
	tok, _ := body["token"].(map[string]any)
	id, _ := tok["id"].(string)
	if id == "" || tok["network_uid"].(float64) == 0 || tok["uses_left"].(float64) != 2 {
		t.Fatalf("token = %v", tok)
	}
	if tok["created_by"].(float64) != float64(env.user.ID) {
		t.Fatalf("created_by = %v, want %d", tok["created_by"], env.user.ID)
	}

	code, body = do(http.MethodGet, "/v1/tokens", "")
	if code != http.StatusOK {
		t.Fatalf("list tokens = %d", code)
	}
	toks, _ := body["tokens"].([]any)
	if len(toks) != 1 {
		t.Fatalf("tokens = %v", body["tokens"])
	}
	if usedBy, ok := toks[0].(map[string]any)["used_by"].([]any); !ok || len(usedBy) != 0 {
		t.Fatalf("used_by = %v, want []", toks[0].(map[string]any)["used_by"])
	}
	if code, _ := do(http.MethodDelete, "/v1/tokens/"+id, ""); code != http.StatusOK {
		t.Fatalf("revoke token = %d, want 200", code)
	}
	if code, _ := do(http.MethodDelete, "/v1/tokens/"+id, ""); code != http.StatusNotFound {
		t.Fatalf("revoke again = %d, want 404", code)
	}
}

func TestRevokeAndPending(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	ctx := context.Background()
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "net-a", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "net-b", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	netA, _ := env.st.GetNetworkByTeamAndID(ctx, env.team.ID, "net-a")
	netB, _ := env.st.GetNetworkByTeamAndID(ctx, env.team.ID, "net-b")
	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-1", NetworkUID: netA.UID, FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.PutNode(ctx, store.Node{PeerID: "peer-1", NetworkUID: netA.UID, LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-2", NetworkUID: netA.UID, FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-3", NetworkUID: netB.UID, FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	do := func(method, path string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, "")
	}

	code, body := do(http.MethodGet, "/v1/networks/net-a/pending")
	if code != http.StatusOK {
		t.Fatalf("pending = %d", code)
	}
	if pending, _ := body["pending"].([]any); len(pending) != 1 || pending[0].(map[string]any)["peer_id"] != "peer-2" {
		t.Fatalf("pending = %v", body["pending"])
	}
	code, body = do(http.MethodGet, "/v1/networks/net-b/pending")
	if code != http.StatusOK {
		t.Fatalf("net-b pending = %d", code)
	}
	if pending, _ := body["pending"].([]any); len(pending) != 1 || pending[0].(map[string]any)["peer_id"] != "peer-3" {
		t.Fatalf("net-b pending = %v", body["pending"])
	}

	if code, _ := do(http.MethodPost, "/v1/networks/net-a/nodes/peer-1/revoke"); code != http.StatusOK {
		t.Fatalf("revoke = %d, want 200", code)
	}
	if _, err := env.st.GetNode(ctx, "peer-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("node after revoke = %v", err)
	}
	if _, err := env.st.GetKnownPeer(ctx, "peer-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("known peer after revoke = %v", err)
	}
	if code, _ := do(http.MethodPost, "/v1/networks/net-a/nodes/peer-3/revoke"); code != http.StatusNotFound {
		t.Fatalf("cross-network revoke = %d, want 404", code)
	}
	if code, _ := do(http.MethodPost, "/v1/networks/net-a/nodes/ghost/revoke"); code != http.StatusNotFound {
		t.Fatalf("revoke unknown = %d, want 404", code)
	}
	if code, _ := do(http.MethodPost, "/v1/networks/net-a/nodes/peer-2/revoke"); code != http.StatusOK {
		t.Fatalf("revoke known-only = %d, want 200", code)
	}
	code, body = do(http.MethodGet, "/v1/networks/net-a/pending")
	if code != http.StatusOK {
		t.Fatalf("pending after revoke = %d", code)
	}
	if pending, _ := body["pending"].([]any); len(pending) != 0 {
		t.Fatalf("pending after revoke = %v", body["pending"])
	}
}

// —— 轻量响应记录器（避免为 healthz 单测起真实 server）——

type httptestRecorder struct {
	code int
	body []byte
}

func (r *httptestRecorder) Header() http.Header  { return http.Header{} }
func (r *httptestRecorder) WriteHeader(code int) { r.code = code }
func (r *httptestRecorder) Write(p []byte) (int, error) {
	r.body = append(r.body, p...)
	return len(p), nil
}
