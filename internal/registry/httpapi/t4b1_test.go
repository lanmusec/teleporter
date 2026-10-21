package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

func createNetAPI(t *testing.T, env *authedEnv, body string) map[string]any {
	t.Helper()
	code, resp := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks", body)
	if code != http.StatusOK {
		t.Fatalf("create network %s = %d %v", body, code, resp)
	}
	n, _ := resp["network"].(map[string]any)
	if n == nil {
		t.Fatalf("create network %s: no network in %v", body, resp)
	}
	return n
}

func TestVnetPlacementAPI(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}

	a := createNetAPI(t, env, `{"id":"net-a","name":"A"}`)
	if a["vnet_placement"] != "10.240.0.0/20" {
		t.Fatalf("auto placement a = %v", a["vnet_placement"])
	}
	b := createNetAPI(t, env, `{"id":"net-b","name":"B"}`)
	if b["vnet_placement"] != "10.240.16.0/20" {
		t.Fatalf("auto placement b = %v", b["vnet_placement"])
	}
	c := createNetAPI(t, env, `{"id":"net-c","name":"C","vnet_placement":"10.240.64.0/20"}`)
	if c["vnet_placement"] != "10.240.64.0/20" {
		t.Fatalf("explicit placement c = %v", c["vnet_placement"])
	}

	if code, body := do(http.MethodPost, "/v1/networks",
		`{"id":"net-dup","vnet_placement":"10.240.64.0/20"}`); code != http.StatusConflict || body["error"] != "vnet_conflict" {
		t.Fatalf("duplicate placement = %d %v", code, body)
	}
	if code, body := do(http.MethodPost, "/v1/networks",
		`{"id":"net-c","vnet_placement":"10.240.80.0/20"}`); code != http.StatusConflict || body["error"] != "network already exists" {
		t.Fatalf("duplicate network id with placement = %d %v", code, body)
	}
	if code, _ := do(http.MethodPost, "/v1/networks", `{"id":"net-out","vnet_placement":"10.0.0.0/20"}`); code != http.StatusBadRequest {
		t.Fatalf("outside placement = %d, want 400", code)
	}
	if code, _ := do(http.MethodPost, "/v1/networks", `{"id":"net-unaligned","vnet_placement":"10.240.96.1/20"}`); code != http.StatusBadRequest {
		t.Fatalf("unaligned placement = %d, want 400", code)
	}

	code, body := do(http.MethodGet, "/v1/vnet-placements?prefix=20", "")
	if code != http.StatusOK {
		t.Fatalf("placements = %d %v", code, body)
	}
	if body["space"] != "10.240.0.0/12" || body["prefix"].(float64) != 20 {
		t.Fatalf("placements meta = %v", body)
	}
	used, _ := body["used"].([]any)
	if len(used) != 3 {
		t.Fatalf("used = %v", body["used"])
	}
	if u0 := used[0].(map[string]any); u0["network_id"] != "net-a" || u0["cidr"] != "10.240.0.0/20" || u0["network_name"] != "A" {
		t.Fatalf("used[0] = %v", u0)
	}
	free, _ := body["free"].([]any)
	if len(free) == 0 || free[0] != "10.240.32.0/20" {
		t.Fatalf("free = %v", body["free"])
	}
	if body["suggested"] != "10.240.32.0/20" {
		t.Fatalf("suggested = %v", body["suggested"])
	}
	// prefix 收敛到 [16,24]：过小/过大均被 clamp，非法值 400；空闲块输出限量。
	code, body = do(http.MethodGet, "/v1/vnet-placements?prefix=8", "")
	if code != http.StatusOK || body["prefix"].(float64) != 16 {
		t.Fatalf("prefix clamp low = %d %v", code, body)
	}
	code, body = do(http.MethodGet, "/v1/vnet-placements?prefix=30", "")
	if code != http.StatusOK || body["prefix"].(float64) != 24 {
		t.Fatalf("prefix clamp high = %d %v", code, body)
	}
	if free, _ := body["free"].([]any); len(free) > maxPlacementFreeBlocks {
		t.Fatalf("free blocks = %d, want <= %d", len(free), maxPlacementFreeBlocks)
	}
	if code, _ := do(http.MethodGet, "/v1/vnet-placements?prefix=abc", ""); code != http.StatusBadRequest {
		t.Fatalf("prefix invalid = %d, want 400", code)
	}

	// 其它团队的 used 项只暴露占用 CIDR，不泄露网络标识。
	other := mustCreateUser(t, env.st, "other-pp", "other-pp@example.com", true)
	otherTeam := mustCreateTeam(t, env.st, other.ID, "other-pp-team", store.TeamOrg)
	if err := env.st.CreateNetwork(context.Background(), store.Network{
		ID: "hidden-net", Name: "Hidden", TeamID: otherTeam.ID, VnetPlacement: "10.240.128.0/20",
	}); err != nil {
		t.Fatal(err)
	}
	code, body = do(http.MethodGet, "/v1/vnet-placements?prefix=20", "")
	if code != http.StatusOK {
		t.Fatalf("placements with other team = %d %v", code, body)
	}
	var hidden map[string]any
	for _, raw := range body["used"].([]any) {
		u := raw.(map[string]any)
		if u["cidr"] == "10.240.128.0/20" {
			hidden = u
		}
	}
	if hidden == nil {
		t.Fatalf("other-team placement missing from used: %v", body["used"])
	}
	if hidden["occupied"] != true {
		t.Fatalf("other-team placement must be marked occupied: %v", hidden)
	}
	if _, ok := hidden["network_id"]; ok {
		t.Fatalf("other-team network_id leaked: %v", hidden)
	}
	if _, ok := hidden["network_name"]; ok {
		t.Fatalf("other-team network_name leaked: %v", hidden)
	}

	// 空网络可改 placement；冲突/非法拒绝。
	if code, body := do(http.MethodPut, "/v1/networks/net-a/vnet-placement", `{"cidr":"10.240.112.0/20"}`); code != http.StatusOK {
		t.Fatalf("update placement a = %d %v", code, body)
	}
	if code, body := do(http.MethodPut, "/v1/networks/net-b/vnet-placement", `{"cidr":"10.240.112.0/20"}`); code != http.StatusConflict || body["error"] != "vnet_conflict" {
		t.Fatalf("update placement conflict = %d %v", code, body)
	}
	if code, _ := do(http.MethodPut, "/v1/networks/net-b/vnet-placement", `{"cidr":"10.240.64.0/20"}`); code != http.StatusConflict {
		t.Fatalf("update placement overlap c = %d, want 409", code)
	}
	if code, _ := do(http.MethodPut, "/v1/networks/net-b/vnet-placement", `{"cidr":"10.240.128.1/20"}`); code != http.StatusBadRequest {
		t.Fatalf("update placement unaligned = %d, want 400", code)
	}
	netB, err := env.st.GetNetworkByTeamAndID(context.Background(), env.team.ID, "net-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.PutNode(context.Background(), store.Node{
		PeerID: "placement-node", NetworkUID: netB.UID, LastSeen: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := do(http.MethodPut, "/v1/networks/net-b/vnet-placement", `{"cidr":"10.240.128.0/20"}`); code != http.StatusConflict || body["error"] != "network_not_empty" {
		t.Fatalf("update placement non-empty = %d %v", code, body)
	}
	// 注册一旦开始（placement_locked=true），即便尚无节点也不可再改 placement。
	netC, err := env.st.GetNetworkByTeamAndID(context.Background(), env.team.ID, "net-c")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.BeginNetworkRegistration(context.Background(), netC.UID); err != nil {
		t.Fatal(err)
	}
	if code, body := do(http.MethodPut, "/v1/networks/net-c/vnet-placement", `{"cidr":"10.240.144.0/20"}`); code != http.StatusConflict || body["error"] != "network_locked" {
		t.Fatalf("update placement locked = %d %v", code, body)
	}

	// 角色：operator+ 可只读 placement 列表（网络创建角色）；viewer 不可读，
	// 也不可建 peering/改 placement；admin 可建 peering。
	viewer := addTeamUser(t, env.st, env.team.ID, "placement-viewer", store.RoleViewer)
	vcli, _ := loginAs(t, env.srv, viewer.Username, testPassword)
	if code, _ := doJSON(t, vcli, http.MethodGet, env.srv.URL+"/v1/vnet-placements", ""); code != http.StatusForbidden {
		t.Fatalf("viewer placements = %d, want 403", code)
	}
	operator := addTeamUser(t, env.st, env.team.ID, "placement-operator", store.RoleOperator)
	ocli, _ := loginAs(t, env.srv, operator.Username, testPassword)
	if code, body := doJSON(t, ocli, http.MethodGet, env.srv.URL+"/v1/vnet-placements", ""); code != http.StatusOK {
		t.Fatalf("operator placements = %d %v, want 200", code, body)
	}
	if code, _ := doJSON(t, vcli, http.MethodPost, env.srv.URL+"/v1/networks/net-a/peerings",
		`{"target_network":"net-b"}`); code != http.StatusForbidden {
		t.Fatalf("viewer peering create = %d, want 403", code)
	}
	if code, _ := doJSON(t, vcli, http.MethodPut, env.srv.URL+"/v1/networks/net-a/vnet-placement",
		`{"cidr":"10.240.144.0/20"}`); code != http.StatusForbidden {
		t.Fatalf("viewer placement update = %d, want 403", code)
	}
	admin := addTeamUser(t, env.st, env.team.ID, "placement-admin", store.RoleAdmin)
	acli, _ := loginAs(t, env.srv, admin.Username, testPassword)
	if code, body := doJSON(t, acli, http.MethodPost, env.srv.URL+"/v1/networks/net-a/peerings",
		`{"target_network":"net-b"}`); code != http.StatusOK {
		t.Fatalf("admin peering create = %d %v", code, body)
	}
}

func TestPeeringAPI(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}
	createNetAPI(t, env, `{"id":"net-a","name":"A"}`)
	createNetAPI(t, env, `{"id":"net-b","name":"B"}`)
	createNetAPI(t, env, `{"id":"net-c","name":"C"}`)

	// legacy 网络（迁移前/直接写入）不可 peering。
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "net-legacy", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	if code, body := do(http.MethodPost, "/v1/networks/net-legacy/peerings",
		`{"target_network":"net-a"}`); code != http.StatusBadRequest || body["error"] != "vnet_placement_required" {
		t.Fatalf("legacy peering = %d %v", code, body)
	}
	// 跨团队目标团队/网络无法解析时统一 404（不泄露团队存在性）。
	if code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"net-b","target_team_id":999}`); code != http.StatusNotFound || body["error"] != "not_found" {
		t.Fatalf("cross-team peering absent target = %d %v", code, body)
	}
	if code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"net-a"}`); code != http.StatusBadRequest {
		t.Fatalf("self peering = %d %v", code, body)
	}

	code, body := do(http.MethodPost, "/v1/networks/net-a/peerings", `{"target_network":"net-b"}`)
	if code != http.StatusOK {
		t.Fatalf("create peering = %d %v", code, body)
	}
	pv := body["peering"].(map[string]any)
	pid := uint64(pv["id"].(float64))
	if pid == 0 || pv["status"] != "pending" || pv["requested_by"].(float64) != float64(env.user.ID) {
		t.Fatalf("peering view = %v", pv)
	}
	peer := pv["peer"].(map[string]any)
	if peer["id"] != "net-b" || peer["vnet_placement"] != "10.240.16.0/20" {
		t.Fatalf("peer view = %v", peer)
	}
	if code, body := do(http.MethodPost, "/v1/networks/net-a/peerings", `{"target_network":"net-b"}`); code != http.StatusConflict || body["error"] != "peering_exists" {
		t.Fatalf("duplicate peering = %d %v", code, body)
	}

	code, body = do(http.MethodGet, "/v1/networks/net-a/peerings", "")
	if code != http.StatusOK {
		t.Fatalf("list network peerings = %d %v", code, body)
	}
	if got, _ := body["peerings"].([]any); len(got) != 1 {
		t.Fatalf("network peerings = %v", body["peerings"])
	}
	code, body = do(http.MethodGet, "/v1/teams/"+itoa(env.team.ID)+"/peerings?status=pending", "")
	if code != http.StatusOK {
		t.Fatalf("team peerings = %d %v", code, body)
	}
	teamViews, _ := body["peerings"].([]any)
	if len(teamViews) != 1 {
		t.Fatalf("team peerings = %v", body["peerings"])
	}
	tv := teamViews[0].(map[string]any)
	if tv["network_a"] == nil || tv["network_b"] == nil {
		t.Fatalf("team peering view = %v", tv)
	}

	// owner 接受 -> active。
	code, body = do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/accept", "")
	if code != http.StatusOK {
		t.Fatalf("accept peering = %d %v", code, body)
	}
	if got := body["peering"].(map[string]any); got["status"] != "active" || got["approved_by"].(float64) != float64(env.user.ID) {
		t.Fatalf("accepted peering = %v", got)
	}
	code, body = do(http.MethodGet, "/v1/teams/"+itoa(env.team.ID)+"/peerings?status=active", "")
	if code != http.StatusOK || len(body["peerings"].([]any)) != 1 {
		t.Fatalf("active list = %d %v", code, body)
	}
	if code, _ := do(http.MethodGet, "/v1/teams/"+itoa(env.team.ID)+"/peerings?status=bogus", ""); code != http.StatusBadRequest {
		t.Fatalf("bogus status = %d, want 400", code)
	}

	// 撤销 -> revoked；pending/active 可重新发起，reject -> rejected。
	code, body = do(http.MethodDelete, "/v1/networks/net-a/peerings/"+itoa(pid), "")
	if code != http.StatusOK || body["peering"].(map[string]any)["status"] != "revoked" {
		t.Fatalf("revoke peering = %d %v", code, body)
	}
	if code, _ := do(http.MethodDelete, "/v1/networks/net-c/peerings/"+itoa(pid), ""); code != http.StatusNotFound {
		t.Fatalf("revoke from unrelated network = %d, want 404", code)
	}
	code, body = do(http.MethodPost, "/v1/networks/net-a/peerings", `{"target_network":"net-b"}`)
	if code != http.StatusOK {
		t.Fatalf("re-create peering = %d %v", code, body)
	}
	pid = uint64(body["peering"].(map[string]any)["id"].(float64))
	code, body = do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/reject", "")
	if code != http.StatusOK || body["peering"].(map[string]any)["status"] != "rejected" {
		t.Fatalf("reject peering = %d %v", code, body)
	}
	if code, body := do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/accept", ""); code != http.StatusConflict || body["error"] != "peering_not_pending" {
		t.Fatalf("accept rejected = %d %v", code, body)
	}

	// 审计：team scope 记录 create/accept/revoke/reject（无 secret）。
	events, err := env.st.ListTeamAudit(context.Background(), env.team.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.Action] = true
	}
	for _, action := range []string{"peering.create", "peering.accept", "peering.revoke", "peering.reject"} {
		if !seen[action] {
			t.Fatalf("audit missing %s (got %v)", action, seen)
		}
	}
}

func TestPeeringFailureAuditAndRateLimit(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}
	createNetAPI(t, env, `{"id":"net-a","name":"A"}`)
	createNetAPI(t, env, `{"id":"net-b","name":"B"}`)
	createNetAPI(t, env, `{"id":"net-c","name":"C"}`)

	code, body := do(http.MethodPost, "/v1/networks/net-a/peerings", `{"target_network":"net-b"}`)
	if code != http.StatusOK {
		t.Fatalf("create peering = %d %v", code, body)
	}
	pid := uint64(body["peering"].(map[string]any)["id"].(float64))
	// 各失败路径均写 peering.*.failure 审计（只含错误码/ID，不含凭据）。
	if code, _ := do(http.MethodPost, "/v1/networks/net-a/peerings", `{"target_network":"net-b"}`); code != http.StatusConflict {
		t.Fatalf("duplicate create = %d, want 409", code)
	}
	if code, _ := do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/accept", ""); code != http.StatusOK {
		t.Fatalf("accept = %d, want 200", code)
	}
	if code, _ := do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/accept", ""); code != http.StatusConflict {
		t.Fatalf("re-accept = %d, want 409", code)
	}
	if code, _ := do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/reject", ""); code != http.StatusConflict {
		t.Fatalf("reject active = %d, want 409", code)
	}
	if code, _ := do(http.MethodDelete, "/v1/networks/net-c/peerings/"+itoa(pid), ""); code != http.StatusNotFound {
		t.Fatalf("revoke unrelated = %d, want 404", code)
	}

	events, err := env.st.ListTeamAudit(context.Background(), env.team.ID, 200, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantFailure := map[string]string{
		"peering.create.failure": "peering_exists",
		"peering.accept.failure": "peering_not_pending",
		"peering.reject.failure": "peering_not_pending",
		"peering.revoke.failure": "not_found",
	}
	for action, wantCode := range wantFailure {
		found := false
		for _, ev := range events {
			if ev.Action != action {
				continue
			}
			if ev.Detail["error"] == wantCode {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("audit missing %s with error=%s (events=%+v)", action, wantCode, events)
		}
	}

	// 限流按 (user, team) 计数：10 次/分钟，超出返回 429 rate_limited。
	limitAdmin := addTeamUser(t, env.st, env.team.ID, "peering-rate-admin", store.RoleAdmin)
	lcli, _ := loginAs(t, env.srv, limitAdmin.Username, testPassword)
	for i := 0; i < peeringCreateRateLimit; i++ {
		code, body := doJSON(t, lcli, http.MethodPost, env.srv.URL+"/v1/networks/net-a/peerings",
			`{"target_network":"net-b"}`)
		if code == http.StatusTooManyRequests {
			t.Fatalf("request %d rate limited too early: %v", i+1, body)
		}
	}
	code, body = doJSON(t, lcli, http.MethodPost, env.srv.URL+"/v1/networks/net-a/peerings",
		`{"target_network":"net-b"}`)
	if code != http.StatusTooManyRequests || body["error"] != "rate_limited" {
		t.Fatalf("rate limit = %d %v, want 429 rate_limited", code, body)
	}
	events, err = env.st.ListTeamAudit(context.Background(), env.team.ID, 400, 0)
	if err != nil {
		t.Fatal(err)
	}
	rateAudited := false
	for _, ev := range events {
		if ev.Action == "peering.create.failure" && ev.Actor == limitAdmin.Username && ev.Detail["error"] == "rate_limited" {
			rateAudited = true
			break
		}
	}
	if !rateAudited {
		t.Fatal("rate-limited peering create not audited")
	}
}

func TestPeeringTeamScopeAPI(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	createNetAPI(t, env, `{"id":"net-a","name":"A"}`)
	createNetAPI(t, env, `{"id":"net-b","name":"B"}`)
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks/net-a/peerings",
		`{"target_network":"net-b"}`)
	if code != http.StatusOK {
		t.Fatalf("create peering = %d %v", code, body)
	}
	pid := uint64(body["peering"].(map[string]any)["id"].(float64))

	// 另一团队 owner 不能审批/查看该 peering（跨团队 404）。
	other := mustCreateUser(t, env.st, "other-owner", "other-owner@example.com", true)
	otherTeam := mustCreateTeam(t, env.st, other.ID, "other-team", store.TeamOrg)
	ocli, _ := loginAs(t, env.srv, other.Username, testPassword)
	if code, _ := doJSON(t, ocli, http.MethodPost,
		env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/accept", ""); code != http.StatusNotFound {
		t.Fatalf("cross-team accept = %d, want 404", code)
	}
	if code, _ := doJSON(t, ocli, http.MethodGet,
		env.srv.URL+"/v1/teams/"+itoa(otherTeam.ID)+"/peerings", ""); code != http.StatusOK {
		t.Fatalf("other team list = %d, want 200", code)
	}

	// 目标团队 owner（同团队 B1 下即本团队 owner）可拒绝；admin 不能审批。
	admin := addTeamUser(t, env.st, env.team.ID, "peering-admin", store.RoleAdmin)
	acli, _ := loginAs(t, env.srv, admin.Username, testPassword)
	if code, _ := doJSON(t, acli, http.MethodPost,
		env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/reject", ""); code != http.StatusForbidden {
		t.Fatalf("admin reject = %d, want 403", code)
	}
}
