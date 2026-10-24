package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func TestHealthzEnrollEndpoints(t *testing.T) {
	st := store.NewMem()
	h, err := Handler(Options{Store: st, Log: discardLogger(), PeerID: "peer-x"})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	code, body := doJSON(t, newJarClient(t), http.MethodGet, srv.URL+"/v1/healthz", "")
	if code != http.StatusOK || body["status"] != "ok" || body["peer_id"] != "peer-x" {
		t.Fatalf("healthz = %d %v", code, body)
	}
	eps, ok := body["enroll_endpoints"].([]any)
	if !ok || len(eps) != 0 {
		t.Fatalf("enroll_endpoints must be [] not null: %v", body["enroll_endpoints"])
	}

	h2, err := Handler(Options{
		Store: st, Log: discardLogger(), PeerID: "peer-y",
		EnrollEndpoints: []string{"/ip4/203.0.113.9/udp/4001/quic-v1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := newHTTPTestServer(t, h2)
	_, body = doJSON(t, newJarClient(t), http.MethodGet, srv2.URL+"/v1/healthz", "")
	if len(body["enroll_endpoints"].([]any)) != 1 {
		t.Fatalf("enroll_endpoints = %v", body["enroll_endpoints"])
	}
}

func TestNetworkCRUDAndAccess(t *testing.T) {
	env := newAuthedEnv(t)
	ctx := context.Background()
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	mustCreateUser(t, env.st, "carol", store.UserRoleUser)
	dave := mustCreateUser(t, env.st, "dave", store.UserRoleUser)
	if err := env.st.SetUserDisabled(ctx, dave.ID, true); err != nil {
		t.Fatal(err)
	}
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)
	base := env.srv.URL

	// 任意已登录用户可建网并成为 owner。
	code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks",
		`{"id":"net-a","name":"Alice Net"}`)
	if code != http.StatusOK {
		t.Fatalf("alice create network = %d %v", code, body)
	}
	nv := body["network"].(map[string]any)
	if nv["id"] != "net-a" || nv["owner_user_id"] != float64(alice.ID) || nv["access"] != networkAccessOwner {
		t.Fatalf("created network = %v", nv)
	}
	// 全局 slug 冲突。
	if code, body := doJSON(t, bobClient, http.MethodPost, base+"/v1/networks",
		`{"id":"net-a","name":"dup"}`); code != http.StatusConflict || body["error"] != "network_exists" {
		t.Fatalf("duplicate network = %d %v", code, body)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks",
		`{"id":"Bad ID","name":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid id = %d", code)
	}

	// 列表可见性：admin 全部；owner 自己；非成员空。
	_, body = doJSON(t, env.client, http.MethodGet, base+"/v1/networks", "")
	nets := body["networks"].([]any)
	if len(nets) != 1 {
		t.Fatalf("admin networks = %v", nets)
	}
	adminView := nets[0].(map[string]any)
	if adminView["access"] != networkAccessAdmin || adminView["owner_username"] != "alice" ||
		adminView["nodes"] != float64(0) {
		t.Fatalf("admin network view = %v", adminView)
	}
	_, body = doJSON(t, aliceClient, http.MethodGet, base+"/v1/networks", "")
	if body["networks"].([]any)[0].(map[string]any)["access"] != networkAccessOwner {
		t.Fatalf("alice networks = %v", body)
	}
	_, body = doJSON(t, carolClient, http.MethodGet, base+"/v1/networks", "")
	if len(body["networks"].([]any)) != 0 {
		t.Fatalf("carol networks = %v", body)
	}
	// 非成员 404，不泄露存在性。
	if code, _ := doJSON(t, carolClient, http.MethodGet, base+"/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("carol detail = %d, want 404", code)
	}
	if code, _ := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/nodes", ""); code != http.StatusNotFound {
		t.Fatalf("bob nodes before join = %d, want 404", code)
	}

	// owner 添加只读成员：仅已存在且启用的用户。
	code, body = doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"bob"}`)
	if code != http.StatusOK || body["member"].(map[string]any)["username"] != "bob" {
		t.Fatalf("add bob = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"bob"}`); code != http.StatusConflict || body["error"] != "already_member" {
		t.Fatalf("duplicate member = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"ghost"}`); code != http.StatusNotFound || body["error"] != "user_not_found" {
		t.Fatalf("unknown member = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"dave"}`); code != http.StatusConflict || body["error"] != "user_disabled" {
		t.Fatalf("disabled member = %d %v", code, body)
	}

	// 成员可读全部资源。
	code, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks", "")
	if body["networks"].([]any)[0].(map[string]any)["access"] != networkAccessMember {
		t.Fatalf("bob networks = %v", body)
	}
	code, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a", "")
	if code != http.StatusOK || body["access"] != networkAccessMember ||
		body["network"].(map[string]any)["owner_username"] != "alice" {
		t.Fatalf("bob detail = %d %v", code, body)
	}
	for _, path := range []string{
		"/v1/networks/net-a/nodes",
		"/v1/networks/net-a/proxy-acl",
		"/v1/networks/net-a/pending",
		"/v1/networks/net-a/config",
		"/v1/networks/net-a/members",
	} {
		if code, body := doJSON(t, bobClient, http.MethodGet, base+path, ""); code != http.StatusOK {
			t.Errorf("member GET %s = %d %v", path, code, body)
		}
	}

	// 成员所有写路由 403（权限判定先于资源校验）。
	writeCases := []struct{ method, path, body string }{
		{http.MethodPost, "/v1/networks/net-a/proxy-acl", `{"dest_cidr":"192.168.1.0/24","protocol":"tcp","ports":"443","enabled":true}`},
		{http.MethodDelete, "/v1/networks/net-a/proxy-acl/1", ""},
		{http.MethodPut, "/v1/networks/net-a/config", `{"renew_interval_sec":20,"proxy_max_streams":128,"proxy_idle_timeout_sec":300,"proxy_udp_enabled":true,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}`},
		{http.MethodPut, "/v1/networks/net-a/nodes/peer-x/config", `{}`},
		{http.MethodPost, "/v1/networks/net-a/nodes/peer-x/revoke", ""},
		{http.MethodPost, "/v1/networks/net-a/members", `{"username":"carol"}`},
		{http.MethodDelete, "/v1/networks/net-a/members/" + itoa(alice.ID), ""},
		{http.MethodDelete, "/v1/networks/net-a", ""},
		{http.MethodPost, "/v1/tokens", `{"network":"net-a","ttl_sec":60,"uses":1}`},
	}
	for _, tc := range writeCases {
		code, body := doJSON(t, bobClient, tc.method, base+tc.path, tc.body)
		if code != http.StatusForbidden {
			t.Errorf("member %s %s = %d %v, want 403", tc.method, tc.path, code, body)
		}
	}

	// owner 写入：ACL 与网络配置。
	code, body = doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/proxy-acl",
		`{"dest_cidr":"192.168.1.0/24","protocol":"tcp","ports":"443","enabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("alice put acl = %d %v", code, body)
	}
	rules := (func() []any {
		_, b := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/proxy-acl", "")
		return b["rules"].([]any)
	})()
	if len(rules) != 1 {
		t.Fatalf("member acl view = %v", rules)
	}
	code, body = doJSON(t, aliceClient, http.MethodPut, base+"/v1/networks/net-a/config",
		`{"renew_interval_sec":25,"proxy_max_streams":64,"proxy_idle_timeout_sec":120,"proxy_udp_enabled":true,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}`)
	if code != http.StatusOK || body["config_revision"].(float64) == 0 {
		t.Fatalf("alice put config = %d %v", code, body)
	}

	// 管理员可写任意网络。
	code, body = doJSON(t, env.client, http.MethodPut, base+"/v1/networks/net-a/config",
		`{"renew_interval_sec":30,"proxy_max_streams":256,"proxy_idle_timeout_sec":300,"proxy_udp_enabled":false,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":134217728}`)
	if code != http.StatusOK {
		t.Fatalf("admin put config = %d %v", code, body)
	}

	// 成员管理：不能移除 owner；owner 可移除成员。
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/members/"+itoa(alice.ID), ""); code != http.StatusConflict || body["error"] != "owner_remove" {
		t.Fatalf("remove owner = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/members/"+itoa(bob.ID), ""); code != http.StatusOK {
		t.Fatalf("remove bob = %d %v", code, body)
	}
	if code, _ := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("bob after removal = %d, want 404", code)
	}

	// 删除网络：有节点时 409；清空后成功。
	net, err := env.st.GetNetworkByID(ctx, "net-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.PutNode(ctx, store.Node{PeerID: "peer-a", NetworkUID: net.UID}); err != nil {
		t.Fatal(err)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodDelete, base+"/v1/networks/net-a", ""); code != http.StatusConflict {
		t.Fatalf("delete non-empty = %d, want 409", code)
	}
	if err := env.st.DeleteNode(ctx, "peer-a"); err != nil {
		t.Fatal(err)
	}
	if code, body := doJSON(t, aliceClient, http.MethodDelete, base+"/v1/networks/net-a", ""); code != http.StatusOK {
		t.Fatalf("delete network = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, base+"/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("deleted network detail = %d", code)
	}

	// 关键动作均写入全局审计。
	_, body = doJSON(t, env.client, http.MethodGet, base+"/v1/audit?limit=500", "")
	actions := map[string]bool{}
	for _, raw := range body["events"].([]any) {
		actions[raw.(map[string]any)["action"].(string)] = true
	}
	for _, want := range []string{"network.create", "member.add", "member.remove", "network.delete"} {
		if !actions[want] {
			t.Errorf("audit missing %s (got %v)", want, actions)
		}
	}
}

func TestTokensVisibilityAndPermissions(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	carol := mustCreateUser(t, env.st, "carol", store.UserRoleUser)
	netA := createNetworkFor(t, env.st, alice.ID, "net-a")
	createNetworkFor(t, env.st, bob.ID, "net-b")
	addNetworkMemberFor(t, env.st, netA.UID, carol.ID, alice.ID)

	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)
	base := env.srv.URL

	create := func(client *http.Client, network string) (string, map[string]any) {
		t.Helper()
		code, body := doJSON(t, client, http.MethodPost, base+"/v1/tokens",
			`{"network":`+quote(network)+`,"ttl_sec":3600,"uses":2}`)
		if code != http.StatusOK {
			t.Fatalf("create token on %s = %d %v", network, code, body)
		}
		tv := body["token"].(map[string]any)
		if !strings.HasPrefix(body["plaintext"].(string), "tp-enr-") {
			t.Fatalf("plaintext = %v", body["plaintext"])
		}
		if tv["network"] != network || tv["created_by_username"] == nil {
			t.Fatalf("token view = %v", tv)
		}
		return tv["id"].(string), tv
	}
	tokenA, _ := create(aliceClient, "net-a")
	tokenB, _ := create(bobClient, "net-b")

	listIDs := func(client *http.Client) []string {
		t.Helper()
		code, body := doJSON(t, client, http.MethodGet, base+"/v1/tokens", "")
		if code != http.StatusOK {
			t.Fatalf("list tokens = %d", code)
		}
		var ids []string
		for _, raw := range body["tokens"].([]any) {
			ids = append(ids, raw.(map[string]any)["id"].(string))
		}
		return ids
	}
	if got := listIDs(aliceClient); len(got) != 1 || got[0] != tokenA {
		t.Fatalf("alice tokens = %v", got)
	}
	if got := listIDs(bobClient); len(got) != 1 || got[0] != tokenB {
		t.Fatalf("bob tokens = %v", got)
	}
	if got := listIDs(carolClient); len(got) != 1 || got[0] != tokenA {
		t.Fatalf("carol tokens = %v", got)
	}
	if got := listIDs(env.client); len(got) != 2 {
		t.Fatalf("admin tokens = %v", got)
	}

	// 只读成员不能创建/吊销；非成员 404。
	if code, _ := doJSON(t, carolClient, http.MethodPost, base+"/v1/tokens",
		`{"network":"net-a","ttl_sec":60,"uses":1}`); code != http.StatusForbidden {
		t.Fatalf("member create token = %d, want 403", code)
	}
	if code, _ := doJSON(t, carolClient, http.MethodPost, base+"/v1/tokens",
		`{"network":"net-b","ttl_sec":60,"uses":1}`); code != http.StatusNotFound {
		t.Fatalf("non-member create token = %d, want 404", code)
	}
	if code, _ := doJSON(t, carolClient, http.MethodDelete, base+"/v1/tokens/"+tokenA, ""); code != http.StatusForbidden {
		t.Fatalf("member delete token = %d, want 403", code)
	}
	if code, _ := doJSON(t, carolClient, http.MethodDelete, base+"/v1/tokens/"+tokenB, ""); code != http.StatusNotFound {
		t.Fatalf("non-member delete token = %d, want 404", code)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodDelete, base+"/v1/tokens/does-not-exist", ""); code != http.StatusNotFound {
		t.Fatalf("unknown token delete = %d", code)
	}

	// owner 吊销自己的令牌；admin 吊销任意网络令牌。
	if code, body := doJSON(t, aliceClient, http.MethodDelete, base+"/v1/tokens/"+tokenA, ""); code != http.StatusOK {
		t.Fatalf("owner delete token = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodDelete, base+"/v1/tokens/"+tokenB, ""); code != http.StatusOK {
		t.Fatalf("admin delete token = %d %v", code, body)
	}
	// 参数校验。
	if code, _ := doJSON(t, aliceClient, http.MethodPost, base+"/v1/tokens",
		`{"network":"net-a","ttl_sec":0,"uses":1}`); code != http.StatusBadRequest {
		t.Fatalf("zero ttl = %d", code)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodPost, base+"/v1/tokens",
		`{"network":"net-a","ttl_sec":60,"uses":0}`); code != http.StatusBadRequest {
		t.Fatalf("zero uses = %d", code)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodPost, base+"/v1/tokens",
		`{"ttl_sec":60,"uses":1}`); code != http.StatusBadRequest {
		t.Fatalf("missing network = %d", code)
	}
}

func TestNetworkNodeResources(t *testing.T) {
	env := newAuthedEnv(t)
	ctx := context.Background()
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	mustCreateUser(t, env.st, "carol", store.UserRoleUser)
	net := createNetworkFor(t, env.st, alice.ID, "net-a")
	addNetworkMemberFor(t, env.st, net.UID, bob.ID, alice.ID)
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)
	base := env.srv.URL

	if _, err := env.st.PutNode(ctx, store.Node{
		PeerID: "peer-a", NetworkUID: net.UID, EgressCIDRs: []string{"192.168.1.0/24"},
		ProxyEnabled: true, ProxyProtocol: "/teleporter/proxy/1.0.0",
	}); err != nil {
		t.Fatal(err)
	}
	// 节点读取。
	code, body := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/nodes", "")
	if code != http.StatusOK || len(body["nodes"].([]any)) != 1 {
		t.Fatalf("bob nodes = %d %v", code, body)
	}
	nodeView := body["nodes"].([]any)[0].(map[string]any)
	if nodeView["peer_id"] != "peer-a" || nodeView["egress_cidrs"].([]any)[0] != "192.168.1.0/24" {
		t.Fatalf("node view = %v", body)
	}
	// 节点配置：member 读；owner 写；非成员 404。
	if code, _ := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/nodes/peer-a/config", ""); code != http.StatusOK {
		t.Fatalf("bob node config = %d", code)
	}
	if code, _ := doJSON(t, bobClient, http.MethodPut, base+"/v1/networks/net-a/nodes/peer-a/config", `{"proxy_idle_timeout_sec":45}`); code != http.StatusForbidden {
		t.Fatalf("member node config write = %d", code)
	}
	code, body = doJSON(t, aliceClient, http.MethodPut, base+"/v1/networks/net-a/nodes/peer-a/config", `{"proxy_idle_timeout_sec":45}`)
	if code != http.StatusOK || body["config_revision"].(float64) == 0 {
		t.Fatalf("owner node config write = %d %v", code, body)
	}
	code, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/nodes/peer-a/config", "")
	eff := body["effective"].(map[string]any)
	if code != http.StatusOK || eff["proxy_idle_timeout_sec"] != float64(45) {
		t.Fatalf("effective config = %d %v", code, body)
	}
	if code, _ := doJSON(t, carolClient, http.MethodGet, base+"/v1/networks/net-a/nodes/peer-a/config", ""); code != http.StatusNotFound {
		t.Fatalf("non-member node config = %d, want 404", code)
	}

	// 待上线节点。
	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-pending", NetworkUID: net.UID}); err != nil {
		t.Fatal(err)
	}
	code, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/pending", "")
	if code != http.StatusOK || len(body["pending"].([]any)) != 1 {
		t.Fatalf("pending = %d %v", code, body)
	}
	if code, _ := doJSON(t, carolClient, http.MethodGet, base+"/v1/networks/net-a/pending", ""); code != http.StatusNotFound {
		t.Fatalf("non-member pending = %d, want 404", code)
	}

	// 吊销：member 403；owner 成功并清除节点/known peer/覆盖。
	if code, _ := doJSON(t, bobClient, http.MethodPost, base+"/v1/networks/net-a/nodes/peer-a/revoke", ""); code != http.StatusForbidden {
		t.Fatalf("member revoke = %d", code)
	}
	code, body = doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/nodes/peer-a/revoke", "")
	if code != http.StatusOK {
		t.Fatalf("owner revoke = %d %v", code, body)
	}
	if _, err := env.st.GetNode(ctx, "peer-a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("node after revoke: %v", err)
	}
	code, body = doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/nodes/peer-pending/revoke", "")
	if code != http.StatusOK {
		t.Fatalf("revoke pending = %d %v", code, body)
	}
	if _, err := env.st.GetKnownPeer(ctx, "peer-pending"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("known peer after revoke: %v", err)
	}
}

func TestProxyACLRoutes(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	mustCreateUser(t, env.st, "carol", store.UserRoleUser)
	net := createNetworkFor(t, env.st, alice.ID, "net-a")
	addNetworkMemberFor(t, env.st, net.UID, bob.ID, alice.ID)
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)
	base := env.srv.URL

	code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/proxy-acl",
		`{"dest_cidr":"192.168.1.0/24","protocol":"tcp","ports":"443","enabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("create proxy acl = %d %v", code, body)
	}
	ruleID := uint64(body["rule"].(map[string]any)["id"].(float64))
	_, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/proxy-acl", "")
	rules := body["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["dest_cidr"] != "192.168.1.0/24" {
		t.Fatalf("proxy acl list = %v", rules)
	}
	if code, _ := doJSON(t, bobClient, http.MethodDelete,
		base+"/v1/networks/net-a/proxy-acl/"+itoa(ruleID), ""); code != http.StatusForbidden {
		t.Fatalf("member proxy acl delete = %d", code)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/proxy-acl",
		`{"dest_cidr":"192.168.1.0/24","protocol":"icmp","enabled":true}`); code != http.StatusBadRequest {
		t.Fatalf("invalid protocol = %d", code)
	}
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/proxy-acl/"+itoa(ruleID), ""); code != http.StatusOK {
		t.Fatalf("owner proxy acl delete = %d %v", code, body)
	}
	if code, _ := doJSON(t, carolClient, http.MethodGet, base+"/v1/networks/net-a/proxy-acl", ""); code != http.StatusNotFound {
		t.Fatalf("non-member proxy acl = %d, want 404", code)
	}
}

func TestDeviceAdminRoutes(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	device, err := env.st.CreateClientDevice(context.Background(), store.ClientDevice{
		UserID: alice.ID, PeerID: "device-a", Name: "laptop", Platform: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	base := env.srv.URL

	code, body := doJSON(t, env.client, http.MethodGet, base+"/v1/devices", "")
	if code != http.StatusOK || len(body["devices"].([]any)) != 1 {
		t.Fatalf("admin devices = %d %v", code, body)
	}
	if body["devices"].([]any)[0].(map[string]any)["username"] != "alice" {
		t.Fatalf("device view = %v", body)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodGet, base+"/v1/devices", ""); code != http.StatusForbidden {
		t.Fatalf("user devices = %d, want 403", code)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodDelete, base+"/v1/devices/"+itoa(device.ID), ""); code != http.StatusForbidden {
		t.Fatalf("user revoke device = %d, want 403", code)
	}
	code, body = doJSON(t, env.client, http.MethodDelete, base+"/v1/devices/"+itoa(device.ID), "")
	if code != http.StatusOK || body["epoch"].(float64) != 1 {
		t.Fatalf("admin revoke device = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodDelete, base+"/v1/devices/"+itoa(device.ID), ""); code != http.StatusNotFound {
		t.Fatalf("revoke again = %d, want 404", code)
	}
}

func TestRelayConfigAndListing(t *testing.T) {
	env := newAuthedEnv(t)
	mustCreateUser(t, env.st, "plain-user", store.UserRoleUser)
	userClient, _ := loginAs(t, env.srv, "plain-user", testPassword)
	base := env.srv.URL

	// 所有登录用户可看中继列表。
	if code, body := doJSON(t, userClient, http.MethodGet, base+"/v1/relays", ""); code != http.StatusOK || len(body["relays"].([]any)) != 0 {
		t.Fatalf("list relays = %d %v", code, body)
	}
	// 仅管理员可读写配置。
	if code, _ := doJSON(t, userClient, http.MethodGet, base+"/v1/relays/config", ""); code != http.StatusForbidden {
		t.Fatalf("user get relay config = %d", code)
	}
	if code, _ := doJSON(t, userClient, http.MethodPut, base+"/v1/relays/config",
		`{"region":"x","max_reservations":1,"circuit_duration_sec":1,"circuit_data_bytes":1}`); code != http.StatusForbidden {
		t.Fatalf("user put relay config = %d", code)
	}
	cfg := `{"region":"test","max_reservations":7,"circuit_duration_sec":60,"circuit_data_bytes":1048576}`
	code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config", cfg)
	if code != http.StatusOK {
		t.Fatalf("admin put relay config = %d %v", code, body)
	}
	code, body = doJSON(t, env.client, http.MethodGet, base+"/v1/relays/config", "")
	got := body["config"].(map[string]any)
	if code != http.StatusOK || got["region"] != "test" || got["max_reservations"] != float64(7) {
		t.Fatalf("get relay config = %d %v", code, body)
	}
	// 0/0 表示单电路不限制；只关闭其中一项是非法组合。
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config",
		`{"region":"test","max_reservations":7,"circuit_duration_sec":0,"circuit_data_bytes":0}`); code != http.StatusOK {
		t.Fatalf("unlimited relay config = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config",
		`{"region":"test","max_reservations":7,"circuit_duration_sec":0,"circuit_data_bytes":1048576}`); code != http.StatusBadRequest {
		t.Fatalf("mixed relay circuit limits = %d, want 400", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config", `{"region":""}`); code != http.StatusBadRequest {
		t.Fatalf("invalid relay config = %d", code)
	}

	if err := env.st.PutRelay(context.Background(), store.Relay{
		PeerID: "relay-1", Addrs: []string{"/ip4/127.0.0.1/udp/1/quic-v1"}, Region: "test", MaxReservations: 7,
	}); err != nil {
		t.Fatal(err)
	}
	code, body = doJSON(t, userClient, http.MethodGet, base+"/v1/relays", "")
	if code != http.StatusOK || len(body["relays"].([]any)) != 1 {
		t.Fatalf("relays after register = %d %v", code, body)
	}

	// relay.config 入审计。
	_, body = doJSON(t, env.client, http.MethodGet, base+"/v1/audit?action=relay.config", "")
	if len(body["events"].([]any)) == 0 {
		t.Fatal("relay.config audit missing")
	}
}
