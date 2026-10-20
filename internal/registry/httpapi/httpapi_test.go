package httpapi

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/njarr/overlink/internal/vnet"
)

func TestHandler(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	if err := st.CreateNetwork(ctx, store.Network{ID: "main", Name: "主网"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutNode(ctx, store.Node{
		PeerID:           "peerA",
		Network:          "main",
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
	if body["peer_id"] != "test-peer" {
		t.Fatalf("healthz peer_id = %v, want %q", body["peer_id"], "test-peer")
	}
	eps, ok := body["enroll_endpoints"].([]any)
	if !ok || eps == nil || len(eps) != 0 {
		t.Fatalf("healthz enroll_endpoints = %#v, want empty array (not null)", body["enroll_endpoints"])
	}

	code, body = get("/v1/networks/main/nodes")
	if code != http.StatusOK {
		t.Fatalf("nodes status = %d", code)
	}
	nodes, _ := body["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("nodes = %v", body["nodes"])
	}

	code, body = get("/v1/networks/main/routes")
	if code != http.StatusOK {
		t.Fatalf("routes status = %d", code)
	}
	routes, _ := body["routes"].([]any)
	if len(routes) != 1 {
		t.Fatalf("routes = %v", body["routes"])
	}

	// 旧无前缀端点已移除 → 404
	resp, err := http.Get(srv.URL + "/v1/nodes")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("legacy /v1/nodes = %d, want 404", resp.StatusCode)
	}
}

func TestHealthzEnrollEndpoints(t *testing.T) {
	pool, err := vnet.ParsePool("10.240.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	h, err := Handler(Options{
		Store:           store.NewMem(),
		Pool:            pool,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		PeerID:          "peer-x",
		EnrollEndpoints: []string{"/ip4/203.0.113.20/udp/4001/quic-v1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/v1/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	eps, ok := body["enroll_endpoints"].([]any)
	if !ok || len(eps) != 1 || eps[0] != "/ip4/203.0.113.20/udp/4001/quic-v1" {
		t.Fatalf("healthz enroll_endpoints = %#v", body["enroll_endpoints"])
	}
}

func TestACLEndpoints(t *testing.T) {
	st := store.NewMem()
	if err := st.CreateNetwork(context.Background(), store.Network{ID: "main"}); err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, st, AuthConfig{})
	defer srv.Close()

	post := func(ruleJSON string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/v1/networks/main/acl", "application/json", strings.NewReader(ruleJSON))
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

	resp, err := http.Get(srv.URL + "/v1/networks/main/acl")
	if err != nil {
		t.Fatal(err)
	}
	var list map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if rules, _ := list["rules"].([]any); len(rules) != 1 {
		t.Fatalf("rules = %v", list["rules"])
	}

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/networks/main/acl/1", nil)
	dresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	dresp.Body.Close()
	if dresp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d", dresp.StatusCode)
	}

	req2, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/networks/main/acl/1", nil)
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
	if err := st.CreateNetwork(context.Background(), store.Network{ID: "main"}); err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, st, AuthConfig{})
	defer srv.Close()

	post := func(body string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/v1/networks/main/acl/trust", "application/json", strings.NewReader(body))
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
	resp, err := http.Get(srv.URL + "/v1/networks/main/acl")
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

	// 创建 / 重复 / 非法 ID / 缺段
	if code, body := do("POST", "/v1/networks", `{"id":"net-a","name":"厂区A","vnet_segment":"10.240.0.0/20"}`); code != http.StatusOK {
		t.Fatalf("create = %d %v", code, body)
	}
	if code, _ := do("POST", "/v1/networks", `{"id":"net-a","name":"厂区A","vnet_segment":"10.240.16.0/20"}`); code != http.StatusConflict {
		t.Fatalf("duplicate create = %d, want 409", code)
	}
	if code, _ := do("POST", "/v1/networks", `{"id":"Bad ID","vnet_segment":"10.240.16.0/20"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid id = %d, want 400", code)
	}
	if code, _ := do("POST", "/v1/networks", `{"id":"net-noseg"}`); code != http.StatusBadRequest {
		t.Fatalf("missing segment = %d, want 400", code)
	}

	// 段校验：池外 / 非网络地址 / 与既有段重叠（带建议）/ 与已分配虚拟段冲突
	if code, _ := do("POST", "/v1/networks", `{"id":"net-x1","vnet_segment":"192.168.0.0/20"}`); code != http.StatusBadRequest {
		t.Fatalf("segment outside pool = %d, want 400", code)
	}
	if code, body := do("POST", "/v1/networks", `{"id":"net-x3","vnet_segment":"10.240.32.0/18"}`); code != http.StatusBadRequest {
		t.Fatalf("non-network address = %d, want 400", code)
	} else if msg, _ := body["error"].(string); !strings.Contains(msg, "10.240.0.0/18") {
		t.Fatalf("non-network address error = %q, want 规范写法提示", msg)
	}
	code, body := do("POST", "/v1/networks", `{"id":"net-x2","vnet_segment":"10.240.0.0/16"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("overlap segment = %d, want 400", code)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "net-a") || !strings.Contains(msg, "最近可用") {
		t.Fatalf("overlap error should name conflict & suggestion: %q", msg)
	}

	// 虚拟段视图：池 / 已用段 / 空闲 / 建议
	code, body = do("GET", "/v1/vnet-pool", "")
	if code != http.StatusOK {
		t.Fatalf("vnet-pool = %d", code)
	}
	if body["pool"] != "10.240.0.0/12" || body["suggestion"] != "10.240.16.0/20" {
		t.Fatalf("vnet-pool = %v", body)
	}
	if segs, _ := body["segments"].([]any); len(segs) != 1 || segs[0].(map[string]any)["owner_id"] != "net-a" {
		t.Fatalf("segments = %v", body["segments"])
	}

	// 列表（无预置网络：仅 net-a，带虚拟段）
	code, body = do("GET", "/v1/networks", "")
	if code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if nets, _ := body["networks"].([]any); len(nets) != 1 {
		t.Fatalf("networks = %v（无预置 default）", body["networks"])
	} else if n0 := nets[0].(map[string]any); n0["vnet_segment"] != "10.240.0.0/20" {
		t.Fatalf("list vnet_segment = %v", n0["vnet_segment"])
	}

	// 嵌套 ACL 隔离：net-a 建互信（通配单条），net-b 不可见
	if code, _ := do("POST", "/v1/networks", `{"id":"net-b","vnet_segment":"10.240.16.0/20"}`); code != http.StatusOK {
		t.Fatalf("create net-b = %d", code)
	}
	// 改段：net-b（空网）可扩可挪；与 net-a 冲突则 400；被占段挪走后空闲
	if code, body := do("PUT", "/v1/networks/net-b/segment", `{"vnet_segment":"10.240.32.0/20"}`); code != http.StatusOK {
		t.Fatalf("move segment = %d %v", code, body)
	}
	if code, _ := do("PUT", "/v1/networks/net-b/segment", `{"vnet_segment":"10.240.0.0/20"}`); code != http.StatusBadRequest {
		t.Fatalf("move onto taken = %d, want 400", code)
	}
	code, body = do("POST", "/v1/networks/net-a/acl/trust", `{"vnet_a":"*","vnet_b":"*"}`)
	if code != http.StatusOK {
		t.Fatalf("trust in net-a = %d %v", code, body)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("net-a trust rules = %v", body["rules"])
	} else if r := rules[0].(map[string]any); r["network"] != "net-a" {
		t.Fatalf("rule network = %v", r["network"])
	}
	if code, body := do("GET", "/v1/networks/net-b/acl", ""); code != http.StatusOK {
		t.Fatalf("net-b acl = %d", code)
	} else if rules, _ := body["rules"].([]any); len(rules) != 0 {
		t.Fatalf("net-b must not see net-a rules: %v", body["rules"])
	}

	// 跨网操作规则 → 404（net-b 下建规则，用 net-a 的路径删它）
	code, body = do("POST", "/v1/networks/net-b/acl", `{"source_vnet":"*","dest_vnet":"*","protocol":"icmp"}`)
	if code != http.StatusOK {
		t.Fatalf("net-b acl = %d", code)
	}
	bRuleID := int(body["rule"].(map[string]any)["id"].(float64))
	if code, _ := do("DELETE", "/v1/networks/net-a/acl/"+strconv.Itoa(bRuleID), ""); code != http.StatusNotFound {
		t.Fatalf("cross-network delete = %d, want 404", code)
	}
	if code, _ := do("DELETE", "/v1/networks/net-b/acl/"+strconv.Itoa(bRuleID), ""); code != http.StatusOK {
		t.Fatalf("net-b delete = %d, want 200", code)
	}

	// 未知组网嵌套访问 → 404；空网可删
	if code, _ := do("GET", "/v1/networks/ghost/nodes", ""); code != http.StatusNotFound {
		t.Fatalf("nested unknown network = %d, want 404", code)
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

func TestConfigAPI(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-a"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-b"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-1", Network: "net-a", FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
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

	// 网络默认配置：建网种子
	code, body := do("GET", "/v1/networks/net-a/config", "")
	if code != http.StatusOK {
		t.Fatalf("get network config = %d", code)
	}
	cfg := body["config"].(map[string]any)
	if cfg["renew_interval_sec"].(float64) != 20 || cfg["tun_mtu"].(float64) != 1350 ||
		cfg["mss_clamp"] != true || cfg["datapath_enabled"] != true || body["config_revision"].(float64) != 0 {
		t.Fatalf("种子配置 = %v", body)
	}
	if code, _ := do("GET", "/v1/networks/ghost/config", ""); code != http.StatusNotFound {
		t.Fatalf("ghost config = %d, want 404", code)
	}

	// PUT 网络默认配置：校验与生效
	bad := []string{
		`{"renew_interval_sec":0,"tun_mtu":1400,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":1}`,
		`{"renew_interval_sec":5,"tun_mtu":100,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":1}`,
		`{"renew_interval_sec":5,"tun_mtu":1400,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":1,"reachable_subnets":["nope"]}`,
	}
	for _, b := range bad {
		if code, _ := do("PUT", "/v1/networks/net-a/config", b); code != http.StatusBadRequest {
			t.Fatalf("invalid config %s = %d, want 400", b, code)
		}
	}
	valid := `{"renew_interval_sec":5,"tun_mtu":1400,"mss_clamp":false,"datapath_enabled":true,"region":"","max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}`
	code, body = do("PUT", "/v1/networks/net-a/config", valid)
	if code != http.StatusOK || body["config_revision"].(float64) != 1 {
		t.Fatalf("put network config = %d %v", code, body)
	}
	if code, _ := do("PUT", "/v1/networks/ghost/config", valid); code != http.StatusNotFound {
		t.Fatalf("put ghost config = %d, want 404", code)
	}

	// 节点配置：known-only 生效值 = 网络默认；跨网 404
	code, body = do("GET", "/v1/networks/net-a/nodes/peer-1/config", "")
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
	if code, _ := do("GET", "/v1/networks/net-b/nodes/peer-1/config", ""); code != http.StatusNotFound {
		t.Fatalf("cross-network node config = %d, want 404", code)
	}
	if code, _ := do("GET", "/v1/networks/net-a/nodes/ghost/config", ""); code != http.StatusNotFound {
		t.Fatalf("ghost node config = %d, want 404", code)
	}

	// PUT 节点覆盖：只改指定项，revision 独立递增；非法值 400
	code, body = do("PUT", "/v1/networks/net-a/nodes/peer-1/config", `{"renew_interval_sec":33,"mss_clamp":true}`)
	if code != http.StatusOK || body["config_revision"].(float64) != 1 {
		t.Fatalf("put node config = %d %v", code, body)
	}
	if code, _ := do("PUT", "/v1/networks/net-a/nodes/peer-1/config", `{"tun_mtu":100}`); code != http.StatusBadRequest {
		t.Fatalf("invalid override = %d, want 400", code)
	}
	code, body = do("GET", "/v1/networks/net-a/nodes/peer-1/config", "")
	eff = body["effective"].(map[string]any)
	if eff["renew_interval_sec"].(float64) != 33 || eff["mss_clamp"] != true || eff["tun_mtu"].(float64) != 1400 {
		t.Fatalf("effective after override = %v", eff)
	}
	if body["config_revision"].(float64) != 2 {
		t.Fatalf("config_revision after override = %v, want 2", body["config_revision"])
	}

	// 节点列表带 config_revision（网络 1 + 覆盖 1）
	if _, err := st.PutNode(ctx, store.Node{PeerID: "peer-1", Network: "net-a", LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	code, body = do("GET", "/v1/networks/net-a/nodes", "")
	if code != http.StatusOK {
		t.Fatalf("nodes = %d", code)
	}
	nodes := body["nodes"].([]any)
	if len(nodes) != 1 || nodes[0].(map[string]any)["config_revision"].(float64) != 2 {
		t.Fatalf("nodes view = %v", body["nodes"])
	}

	// 吊销：节点配置一并清除
	if code, _ := do("POST", "/v1/networks/net-a/nodes/peer-1/revoke", ""); code != http.StatusOK {
		t.Fatalf("revoke = %d", code)
	}
	if _, _, err := st.GetNodeConfig(ctx, "peer-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("node config after revoke = %v, want ErrNotFound", err)
	}

	// 中继配置：GET 默认 → PUT → GET 生效；非法 400
	code, body = do("GET", "/v1/relays/config", "")
	if code != http.StatusOK || body["config"].(map[string]any)["region"] != "default" {
		t.Fatalf("relay config default = %d %v", code, body)
	}
	code, body = do("PUT", "/v1/relays/config", `{"region":"sh-1","max_reservations":8,"circuit_duration_sec":60,"circuit_data_bytes":1048576}`)
	if code != http.StatusOK {
		t.Fatalf("put relay config = %d %v", code, body)
	}
	code, body = do("GET", "/v1/relays/config", "")
	rcfg := body["config"].(map[string]any)
	if rcfg["region"] != "sh-1" || rcfg["max_reservations"].(float64) != 8 {
		t.Fatalf("relay config = %v", rcfg)
	}
	if code, _ := do("PUT", "/v1/relays/config", `{"region":"","max_reservations":8,"circuit_duration_sec":60,"circuit_data_bytes":1}`); code != http.StatusBadRequest {
		t.Fatalf("invalid relay config = %d, want 400", code)
	}
}

func newTestServer(t *testing.T, st store.Store, auth AuthConfig) *httptest.Server {
	t.Helper()
	pool, err := vnet.ParsePool("10.240.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	h, err := Handler(Options{
		Store:  st,
		Pool:   pool,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:   auth,
		PeerID: "test-peer",
	})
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

func TestTokensAPI(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-a"}); err != nil {
		t.Fatal(err)
	}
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

	// 校验：缺 network / 未知 network / ttl / uses
	if code, _ := do("POST", "/v1/tokens", `{"ttl_sec":60,"uses":1}`); code != http.StatusBadRequest {
		t.Fatalf("missing network = %d, want 400", code)
	}
	if code, _ := do("POST", "/v1/tokens", `{"network":"ghost","ttl_sec":60,"uses":1}`); code != http.StatusNotFound {
		t.Fatalf("unknown network = %d, want 404", code)
	}
	if code, _ := do("POST", "/v1/tokens", `{"network":"net-a","ttl_sec":0,"uses":1}`); code != http.StatusBadRequest {
		t.Fatalf("ttl 0 = %d, want 400", code)
	}
	if code, _ := do("POST", "/v1/tokens", `{"network":"net-a","ttl_sec":60,"uses":0}`); code != http.StatusBadRequest {
		t.Fatalf("uses 0 = %d, want 400", code)
	}

	// 创建：明文仅返回一次（ol-enr- 前缀 + 48 hex）
	code, body := do("POST", "/v1/tokens", `{"network":"net-a","ttl_sec":3600,"uses":2}`)
	if code != http.StatusOK {
		t.Fatalf("create token = %d %v", code, body)
	}
	plain, _ := body["plaintext"].(string)
	if !strings.HasPrefix(plain, "ol-enr-") || len(plain) != len("ol-enr-")+48 {
		t.Fatalf("plaintext = %q", plain)
	}
	tok, _ := body["token"].(map[string]any)
	id, _ := tok["id"].(string)
	if id == "" || tok["network"] != "net-a" || tok["uses_left"].(float64) != 2 {
		t.Fatalf("token = %v", tok)
	}
	if _, hasPlain := tok["plaintext"]; hasPlain {
		t.Fatal("token 记录不应包含明文")
	}

	// 列表：不含明文/hash；used_by 为空数组
	code, body = do("GET", "/v1/tokens", "")
	if code != http.StatusOK {
		t.Fatalf("list tokens = %d", code)
	}
	toks, _ := body["tokens"].([]any)
	if len(toks) != 1 {
		t.Fatalf("tokens = %v", body["tokens"])
	}
	t0 := toks[0].(map[string]any)
	if _, hasPlain := t0["plaintext"]; hasPlain {
		t.Fatal("列表不应含明文")
	}
	if usedBy, ok := t0["used_by"].([]any); !ok || len(usedBy) != 0 {
		t.Fatalf("used_by = %v, want []", t0["used_by"])
	}

	// 吊销：物理删除；再删 404
	if code, _ := do("DELETE", "/v1/tokens/"+id, ""); code != http.StatusOK {
		t.Fatalf("revoke token = %d, want 200", code)
	}
	if code, _ := do("DELETE", "/v1/tokens/"+id, ""); code != http.StatusNotFound {
		t.Fatalf("revoke again = %d, want 404", code)
	}
	if code, body := do("GET", "/v1/tokens", ""); code != http.StatusOK {
		t.Fatalf("list after revoke = %d", code)
	} else if toks, _ := body["tokens"].([]any); len(toks) != 0 {
		t.Fatalf("tokens after revoke = %v", body["tokens"])
	}
}

func TestRevokeAndPending(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-a"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-b"}); err != nil {
		t.Fatal(err)
	}
	// peer-1：已入网且在线；peer-2：已入网未注册（pending）；peer-3：属 net-b
	if err := st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-1", Network: "net-a", FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutNode(ctx, store.Node{PeerID: "peer-1", Network: "net-a", LastSeen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-2", Network: "net-a", FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-3", Network: "net-b", FirstEnrolledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, st, AuthConfig{})
	defer srv.Close()

	do := func(method, path string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	// pending：net-a 仅 peer-2（peer-1 已注册、peer-3 属 net-b）
	code, body := do("GET", "/v1/networks/net-a/pending")
	if code != http.StatusOK {
		t.Fatalf("pending = %d", code)
	}
	pending, _ := body["pending"].([]any)
	if len(pending) != 1 || pending[0].(map[string]any)["peer_id"] != "peer-2" {
		t.Fatalf("pending = %v", body["pending"])
	}
	code, body = do("GET", "/v1/networks/net-b/pending")
	if code != http.StatusOK {
		t.Fatalf("net-b pending = %d", code)
	}
	if pending, _ := body["pending"].([]any); len(pending) != 1 || pending[0].(map[string]any)["peer_id"] != "peer-3" {
		t.Fatalf("net-b pending = %v", body["pending"])
	}

	// revoke peer-1：节点记录 + known_peers 一并删除
	if code, _ := do("POST", "/v1/networks/net-a/nodes/peer-1/revoke"); code != http.StatusOK {
		t.Fatalf("revoke = %d, want 200", code)
	}
	if _, err := st.GetNode(ctx, "peer-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("node after revoke = %v, want ErrNotFound", err)
	}
	if _, err := st.GetKnownPeer(ctx, "peer-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("known peer after revoke = %v, want ErrNotFound", err)
	}

	// 跨网 revoke → 404；未知 peer → 404；仅 known（peer-2）→ 200
	if code, _ := do("POST", "/v1/networks/net-a/nodes/peer-3/revoke"); code != http.StatusNotFound {
		t.Fatalf("cross-network revoke = %d, want 404", code)
	}
	if code, _ := do("POST", "/v1/networks/net-a/nodes/ghost/revoke"); code != http.StatusNotFound {
		t.Fatalf("revoke unknown = %d, want 404", code)
	}
	if code, _ := do("POST", "/v1/networks/net-a/nodes/peer-2/revoke"); code != http.StatusOK {
		t.Fatalf("revoke known-only = %d, want 200", code)
	}
	// 场景 netns 验收依赖：无 token 未入网节点，pending 不再出现
	if code, body := do("GET", "/v1/networks/net-a/pending"); code != http.StatusOK {
		t.Fatalf("pending after revoke = %d", code)
	} else if pending, _ := body["pending"].([]any); len(pending) != 0 {
		t.Fatalf("pending after revoke = %v", body["pending"])
	}
}
