package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/version"
)

func TestHandler(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	if _, err := st.PutNode(ctx, store.Node{
		PeerID:           "peerA",
		Network:          "default",
		Addrs:            []string{"/ip4/127.0.0.1/udp/14001/quic-v1"},
		ReachableSubnets: []string{"192.168.1.0/24"},
		Vnets:            []store.Vnet{{RealSubnet: "192.168.1.0/24", Cidr: "10.240.0.0/24", GatewayVIP: "10.240.0.1"}},
		LastSeen:         time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, st, AuthConfig{})
	defer srv.Close()

	get := func(path string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, m
	}

	code, body := get("/v1/healthz")
	if code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("healthz = %d %v", code, body)
	}
	if body["version"] != version.Version {
		t.Fatalf("healthz version = %v, want %q", body["version"], version.Version)
	}

	code, body = get("/v1/nodes")
	if code != http.StatusOK {
		t.Fatalf("nodes status = %d", code)
	}
	nodes, _ := body["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("nodes = %v", body["nodes"])
	}

	code, body = get("/v1/routes")
	if code != http.StatusOK {
		t.Fatalf("routes status = %d", code)
	}
	routes, _ := body["routes"].([]any)
	if len(routes) != 1 {
		t.Fatalf("routes = %v", body["routes"])
	}
}

func TestACLEndpoints(t *testing.T) {
	st := store.NewMem()
	srv := newTestServer(t, st, AuthConfig{})
	defer srv.Close()

	post := func(ruleJSON string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/v1/acl", "application/json", strings.NewReader(ruleJSON))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, m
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

	code, body = post(`{"source_vnet":"bad","dest_vnet":"10.240.2.0/24","protocol":"tcp"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid create status = %d, body = %v", code, body)
	}

	resp, err := http.Get(srv.URL + "/v1/acl")
	if err != nil {
		t.Fatal(err)
	}
	var list map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if rules, _ := list["rules"].([]any); len(rules) != 1 {
		t.Fatalf("rules = %v", list["rules"])
	}

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/acl/1", nil)
	dresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	dresp.Body.Close()
	if dresp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d", dresp.StatusCode)
	}

	req2, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/acl/1", nil)
	dresp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("double delete status = %d, want 404", dresp2.StatusCode)
	}
}

func TestACLTrustEndpoint(t *testing.T) {
	st := store.NewMem()
	srv := newTestServer(t, st, AuthConfig{})
	defer srv.Close()

	post := func(body string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/v1/acl/trust", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	// 双向互信：一条请求生成两个方向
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

	// 通配符全网互信（a==b="*"）：单条规则
	code, body = post(`{"vnet_a":"*","vnet_b":"*","protocol":"icmp"}`)
	if code != http.StatusOK {
		t.Fatalf("wildcard trust status = %d", code)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("wildcard trust rules = %v", body["rules"])
	} else if r := rules[0].(map[string]any); r["source_vnet"] != "*" || r["dest_vnet"] != "*" {
		t.Fatalf("wildcard rule = %v", r)
	}

	// 非法网段 → 400
	if code, _ := post(`{"vnet_a":"bad","vnet_b":"10.240.2.0/24"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid trust status = %d", code)
	}

	// 总计 3 条规则落库
	resp, err := http.Get(srv.URL + "/v1/acl")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if rules, _ := list["rules"].([]any); len(rules) != 3 {
		t.Fatalf("total rules = %v", list["rules"])
	}
}

func TestNetworksAPI(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	srv := newTestServer(t, st, AuthConfig{})
	defer srv.Close()

	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rd)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	// 创建 / 重复 / 非法 ID
	if code, body := do("POST", "/v1/networks", `{"id":"net-a","name":"厂区A"}`); code != http.StatusOK {
		t.Fatalf("create = %d %v", code, body)
	}
	if code, _ := do("POST", "/v1/networks", `{"id":"net-a"}`); code != http.StatusConflict {
		t.Fatalf("duplicate create = %d, want 409", code)
	}
	if code, _ := do("POST", "/v1/networks", `{"id":"Bad ID"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid id = %d, want 400", code)
	}

	// 列表含 default 与 net-a
	code, body := do("GET", "/v1/networks", "")
	if code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if nets, _ := body["networks"].([]any); len(nets) != 2 {
		t.Fatalf("networks = %v", body["networks"])
	}

	// 嵌套 ACL：net-a 下建互信（通配单条），default 视图不可见
	code, body = do("POST", "/v1/networks/net-a/acl/trust", `{"vnet_a":"*","vnet_b":"*"}`)
	if code != http.StatusOK {
		t.Fatalf("trust in net-a = %d %v", code, body)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("net-a trust rules = %v", body["rules"])
	} else if r := rules[0].(map[string]any); r["network"] != "net-a" {
		t.Fatalf("rule network = %v", r["network"])
	}
	if code, body := do("GET", "/v1/acl", ""); code != http.StatusOK {
		t.Fatalf("default acl = %d", code)
	} else if rules, _ := body["rules"].([]any); len(rules) != 0 {
		t.Fatalf("default acl must not see net-a rules: %v", body["rules"])
	}
	if code, body := do("GET", "/v1/networks/net-a/acl", ""); code != http.StatusOK {
		t.Fatalf("net-a acl = %d", code)
	} else if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("net-a acl = %v", body["rules"])
	}

	// 旧端点等价 default：建一条规则，再用 net-a 的路径删它 → 404（跨网不可操作）
	code, body = do("POST", "/v1/acl", `{"source_vnet":"*","dest_vnet":"*","protocol":"icmp"}`)
	if code != http.StatusOK {
		t.Fatalf("legacy acl = %d", code)
	}
	defaultRuleID := int(body["rule"].(map[string]any)["id"].(float64))
	if code, _ := do("DELETE", "/v1/networks/net-a/acl/"+strconv.Itoa(defaultRuleID), ""); code != http.StatusNotFound {
		t.Fatalf("cross-network delete = %d, want 404", code)
	}
	if code, _ := do("DELETE", "/v1/acl/"+strconv.Itoa(defaultRuleID), ""); code != http.StatusOK {
		t.Fatalf("legacy delete = %d, want 200", code)
	}

	// 未知组网嵌套访问 → 404；default 不可删；空网可删
	if code, _ := do("GET", "/v1/networks/ghost/nodes", ""); code != http.StatusNotFound {
		t.Fatalf("nested unknown network = %d, want 404", code)
	}
	if code, _ := do("DELETE", "/v1/networks/default", ""); code != http.StatusBadRequest {
		t.Fatalf("delete default = %d, want 400", code)
	}
	if code, _ := do("DELETE", "/v1/networks/net-a", ""); code != http.StatusOK {
		t.Fatalf("delete net-a = %d, want 200", code)
	}
	if code, _ := do("DELETE", "/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("delete again = %d, want 404", code)
	}

	// 非空组网不可删
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutNode(ctx, store.Node{PeerID: "p-x", Network: "net-x", LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if code, _ := do("DELETE", "/v1/networks/net-x", ""); code != http.StatusConflict {
		t.Fatalf("delete non-empty = %d, want 409", code)
	}
}

func newTestServer(t *testing.T, st store.Store, auth AuthConfig) *httptest.Server {
	t.Helper()
	h, err := Handler(st, slog.New(slog.NewTextHandler(io.Discard, nil)), auth)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestRelaysEndpoint(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	if err := st.PutRelay(ctx, store.Relay{
		PeerID: "relayA", Addrs: []string{"/ip4/203.0.113.1/udp/4002/quic-v1"},
		Region: "cn", MaxReservations: 8, LastSeen: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, st, AuthConfig{})

	resp, err := http.Get(srv.URL + "/v1/relays")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("relays = %d", resp.StatusCode)
	}
	var body struct {
		Relays []store.Relay `json:"relays"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Relays) != 1 || body.Relays[0].PeerID != "relayA" || body.Relays[0].Region != "cn" {
		t.Fatalf("relays = %+v", body.Relays)
	}
}
