package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

// mkTeamNet 直接在 store 建网络（用于非活动团队）。
func mkTeamNet(t *testing.T, st store.Store, teamID uint64, id, name, placement string) store.Network {
	t.Helper()
	if err := st.CreateNetwork(context.Background(), store.Network{
		ID: id, Name: name, TeamID: teamID, VnetPlacement: placement,
	}); err != nil {
		t.Fatalf("create network %d/%s: %v", teamID, id, err)
	}
	n, err := st.GetNetworkByTeamAndID(context.Background(), teamID, id)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// teamPendingView 返回团队视角下指定方向的唯一 peering 视图。
func teamPendingView(t *testing.T, client *http.Client, srvURL string, teamID uint64) map[string]any {
	t.Helper()
	code, body := doJSON(t, client, http.MethodGet,
		srvURL+"/v1/teams/"+itoa(teamID)+"/peerings?status=pending", "")
	if code != http.StatusOK {
		t.Fatalf("team %d peerings = %d %v", teamID, code, body)
	}
	views, _ := body["peerings"].([]any)
	if len(views) != 1 {
		t.Fatalf("team %d pending = %v", teamID, body["peerings"])
	}
	return views[0].(map[string]any)
}

func assertNoRawPeeringUserIDs(t *testing.T, where string, v map[string]any) {
	t.Helper()
	if got := v["requested_by"].(float64); got != 0 {
		t.Fatalf("%s requested_by = %v, want 0 (cross-team masked)", where, got)
	}
	if got := v["approved_by"].(float64); got != 0 {
		t.Fatalf("%s approved_by = %v, want 0 (cross-team masked)", where, got)
	}
}

// TestCrossTeamPeeringSameSlugView 覆盖 T4-B2：双方网络使用相同 slug
// （default）时，团队视角的 local_network/peer_network 仍正确；跨团队行
// 不暴露发起/批准用户 ID；network_a/network_b 兼容字段保留。
func TestCrossTeamPeeringSameSlugView(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}
	// 双方同名 slug=default，name/placement 不同以区分两侧。
	createNetAPI(t, env, `{"id":"default","name":"A default"}`)
	ownerB := mustCreateUser(t, env.st, "team-b-same-slug", "team-b-same-slug@example.com", true)
	teamB := mustCreateTeam(t, env.st, ownerB.ID, "team-b-same-slug", store.TeamOrg)
	mkTeamNet(t, env.st, teamB.ID, "default", "B default", "10.240.16.0/20")
	bcli, _ := loginAs(t, env.srv, ownerB.Username, testPassword)

	code, body := do(http.MethodPost, "/v1/networks/default/peerings",
		`{"target_network":"default","target_team_id":`+itoa(teamB.ID)+`}`)
	if code != http.StatusOK {
		t.Fatalf("cross-team same-slug create = %d %v", code, body)
	}
	pid := uint64(body["peering"].(map[string]any)["id"].(float64))

	tvA := teamPendingView(t, env.client, env.srv.URL, env.team.ID)
	if tvA["direction"] != "outgoing" || tvA["network_a"] == nil || tvA["network_b"] == nil {
		t.Fatalf("team A view = %v", tvA)
	}
	la := tvA["local_network"].(map[string]any)
	if la["id"] != "default" || la["name"] != "A default" {
		t.Fatalf("team A local_network = %v", la)
	}
	pa := tvA["peer_network"].(map[string]any)
	if pa["id"] != "default" || pa["name"] != "B default" || pa["vnet_placement"] != "10.240.16.0/20" {
		t.Fatalf("team A peer_network = %v", pa)
	}
	if pt := tvA["peer_team"].(map[string]any); pt["id"].(float64) != float64(teamB.ID) {
		t.Fatalf("team A peer_team = %v", pt)
	}
	assertNoRawPeeringUserIDs(t, "team A cross-team view", tvA)

	tvB := teamPendingView(t, bcli, env.srv.URL, teamB.ID)
	if tvB["direction"] != "incoming" {
		t.Fatalf("team B view = %v", tvB)
	}
	lb := tvB["local_network"].(map[string]any)
	if lb["id"] != "default" || lb["name"] != "B default" {
		t.Fatalf("team B local_network = %v", lb)
	}
	pb := tvB["peer_network"].(map[string]any)
	if pb["id"] != "default" || pb["name"] != "A default" || pb["vnet_placement"] != "10.240.0.0/20" {
		t.Fatalf("team B peer_network = %v", pb)
	}
	assertNoRawPeeringUserIDs(t, "team B cross-team view", tvB)

	// 目标团队批准后，响应与列表仍以本团队视角给出 local/peer 且不含用户 ID。
	code, body = doJSON(t, bcli, http.MethodPost,
		env.srv.URL+"/v1/teams/"+itoa(teamB.ID)+"/peerings/"+itoa(pid)+"/accept", "")
	if code != http.StatusOK {
		t.Fatalf("accept = %d %v", code, body)
	}
	av := body["peering"].(map[string]any)
	if av["status"] != "active" || av["local_network"].(map[string]any)["name"] != "B default" ||
		av["peer_network"].(map[string]any)["name"] != "A default" {
		t.Fatalf("accepted view = %v", av)
	}
	assertNoRawPeeringUserIDs(t, "cross-team decision view", av)

	code, body = do(http.MethodGet, "/v1/teams/"+itoa(env.team.ID)+"/peerings?status=active", "")
	if code != http.StatusOK {
		t.Fatalf("team A active list = %d %v", code, body)
	}
	got := body["peerings"].([]any)[0].(map[string]any)
	if got["local_network"].(map[string]any)["name"] != "A default" ||
		got["peer_network"].(map[string]any)["name"] != "B default" {
		t.Fatalf("team A active view = %v", got)
	}
	assertNoRawPeeringUserIDs(t, "team A active cross-team view", got)
}

// TestSuspendedTeamScopedAccess 覆盖 T4-B2：用户以其它团队为活动团队时，
// 对停用团队的团队作用域端点（settings/members/invites/audit/peerings
// accept|reject）一律 403 team_suspended；正常团队不受影响；非成员仍 404
// （不泄露停用状态）。
func TestSuspendedTeamScopedAccess(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	ctx := context.Background()
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}
	createNetAPI(t, env, `{"id":"net-a","name":"A"}`)

	// 同一 owner 另有两个团队 B（稍后停用）与 C（保持正常）。
	teamB := mustCreateTeam(t, env.st, env.user.ID, "team-b-suspended", store.TeamOrg)
	teamC := mustCreateTeam(t, env.st, env.user.ID, "team-c-active", store.TeamOrg)
	mkTeamNet(t, env.st, teamB.ID, "net-b", "B", "10.240.32.0/20")
	mkTeamNet(t, env.st, teamC.ID, "net-c", "C", "10.240.48.0/20")

	createCross := func(teamID uint64, network string) uint64 {
		t.Helper()
		code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
			`{"target_network":`+quote(network)+`,"target_team_id":`+itoa(teamID)+`}`)
		if code != http.StatusOK {
			t.Fatalf("create peering -> team %d = %d %v", teamID, code, body)
		}
		return uint64(body["peering"].(map[string]any)["id"].(float64))
	}
	pidB := createCross(teamB.ID, "net-b")
	pidC := createCross(teamC.ID, "net-c")

	if err := env.st.SetTeamSuspended(ctx, teamB.ID, true, "abuse", 1, time.Now()); err != nil {
		t.Fatal(err)
	}

	// 团队作用域端点：settings/members/invites/audit/peerings 全部 403。
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/v1/teams/" + itoa(teamB.ID), `{"name":"renamed"}`},
		{http.MethodGet, "/v1/teams/" + itoa(teamB.ID) + "/members", ""},
		{http.MethodGet, "/v1/teams/" + itoa(teamB.ID) + "/invites", ""},
		{http.MethodGet, "/v1/teams/" + itoa(teamB.ID) + "/audit", ""},
		{http.MethodGet, "/v1/teams/" + itoa(teamB.ID) + "/peerings", ""},
		{http.MethodPost, "/v1/teams/" + itoa(teamB.ID) + "/peerings/" + itoa(pidB) + "/accept", ""},
		{http.MethodPost, "/v1/teams/" + itoa(teamB.ID) + "/peerings/" + itoa(pidB) + "/reject", ""},
	} {
		code, body := do(tc.method, tc.path, tc.body)
		if code != http.StatusForbidden || body["error"] != "team_suspended" {
			t.Fatalf("%s %s on suspended team = %d %v, want 403 team_suspended", tc.method, tc.path, code, body)
		}
	}
	// 停用团队的 pending peering 状态不变（A→C 仍在等待，A→B 仍为 pending）。
	code, body := do(http.MethodGet, "/v1/teams/"+itoa(env.team.ID)+"/peerings?status=pending", "")
	if code != http.StatusOK {
		t.Fatalf("requester pending list = %d %v", code, body)
	}
	foundB := false
	for _, raw := range body["peerings"].([]any) {
		v := raw.(map[string]any)
		if uint64(v["id"].(float64)) == pidB {
			foundB = v["status"] == "pending"
		}
	}
	if !foundB {
		t.Fatalf("peering %d after suspended accept/reject attempts = %v", pidB, body["peerings"])
	}

	// 非成员访问停用团队仍为 404（不泄露存在性/停用状态）。
	outsider := addTeamUser(t, env.st, env.team.ID, "outsider", store.RoleViewer)
	ocli, _ := loginAs(t, env.srv, outsider.Username, testPassword)
	if code, body := doJSON(t, ocli, http.MethodGet,
		env.srv.URL+"/v1/teams/"+itoa(teamB.ID)+"/members", ""); code != http.StatusNotFound {
		t.Fatalf("outsider suspended team = %d %v, want 404", code, body)
	}

	// 正常团队（C）不受影响：owner 可批准。
	if code, body := do(http.MethodPost,
		"/v1/teams/"+itoa(teamC.ID)+"/peerings/"+itoa(pidC)+"/accept", ""); code != http.StatusOK ||
		body["peering"].(map[string]any)["status"] != "active" {
		t.Fatalf("active team accept = %d %v", code, body)
	}

	// 解除停用后 B 恢复可操作（证明限制仅来自 suspension）。
	if err := env.st.SetTeamSuspended(ctx, teamB.ID, false, "", 0, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if code, body := do(http.MethodPost,
		"/v1/teams/"+itoa(teamB.ID)+"/peerings/"+itoa(pidB)+"/accept", ""); code != http.StatusOK ||
		body["peering"].(map[string]any)["status"] != "active" {
		t.Fatalf("accept after unsuspend = %d %v", code, body)
	}
}

// TestCrossTeamPeeringAPI 覆盖 T4-B2：跨团队发起（仅 owner）、目标团队 owner
// 审批、发起方不可审批、双方可见 direction/peer_*、任一侧撤销、通用 404、
// placement 必需与双方团队审计。
func TestCrossTeamPeeringAPI(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		return doJSON(t, env.client, method, env.srv.URL+path, body)
	}
	createNetAPI(t, env, `{"id":"net-a","name":"A"}`)
	createNetAPI(t, env, `{"id":"net-a2","name":"A2"}`)

	// 目标团队 B：owner + 两个 placed 网络（net-b/net-b2）+ legacy 网络。
	ownerB := mustCreateUser(t, env.st, "team-b-owner", "team-b-owner@example.com", true)
	teamB := mustCreateTeam(t, env.st, ownerB.ID, "team-b", store.TeamOrg)
	bcli, _ := loginAs(t, env.srv, ownerB.Username, testPassword)
	mkNet := func(teamID uint64, id, placement string) store.Network {
		t.Helper()
		if err := env.st.CreateNetwork(context.Background(), store.Network{
			ID: id, Name: id, TeamID: teamID, VnetPlacement: placement,
		}); err != nil {
			t.Fatalf("create network %s: %v", id, err)
		}
		n, err := env.st.GetNetworkByTeamAndID(context.Background(), teamID, id)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	mkNet(teamB.ID, "net-b", "10.240.32.0/20")
	mkNet(teamB.ID, "net-b2", "10.240.48.0/20")
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "net-legacy-b", TeamID: teamB.ID}); err != nil {
		t.Fatal(err)
	}

	// 跨团队发起仅 owner：本团队 admin 返回 403 owner_required（先于目标解析）。
	adminA := addTeamUser(t, env.st, env.team.ID, "cross-admin-a", store.RoleAdmin)
	acli, _ := loginAs(t, env.srv, adminA.Username, testPassword)
	if code, body := doJSON(t, acli, http.MethodPost, env.srv.URL+"/v1/networks/net-a/peerings",
		`{"target_network":"net-b","target_team_id":`+itoa(teamB.ID)+`}`); code != http.StatusForbidden || body["error"] != "owner_required" {
		t.Fatalf("admin cross-team create = %d %v, want 403 owner_required", code, body)
	}

	// 目标团队/网络解析失败一律通用 404（不存在团队与存在团队错误网络一致）。
	codeMissingTeam, bodyMissingTeam := do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"net-b","target_team_id":987654}`)
	if codeMissingTeam != http.StatusNotFound || bodyMissingTeam["error"] != "not_found" {
		t.Fatalf("cross-team missing team = %d %v, want generic 404", codeMissingTeam, bodyMissingTeam)
	}
	if code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"nope","target_team_id":`+itoa(teamB.ID)+`}`); code != http.StatusNotFound || body["error"] != "not_found" {
		t.Fatalf("cross-team missing network = %d %v, want generic 404", code, body)
	}

	// legacy（无 placement）目标返回 vnet_placement_required。
	if code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"net-legacy-b","target_team_id":`+itoa(teamB.ID)+`}`); code != http.StatusBadRequest || body["error"] != "vnet_placement_required" {
		t.Fatalf("cross-team legacy = %d %v", code, body)
	}

	// owner 发起 -> pending；视图含 peer_team/peer_network 与既有字段。
	code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"net-b","target_team_id":`+itoa(teamB.ID)+`}`)
	if code != http.StatusOK {
		t.Fatalf("owner cross-team create = %d %v", code, body)
	}
	pv := body["peering"].(map[string]any)
	pid := uint64(pv["id"].(float64))
	if pid == 0 || pv["status"] != "pending" || pv["requested_by"].(float64) != float64(env.user.ID) {
		t.Fatalf("cross-team peering view = %v", pv)
	}
	if pt := pv["peer_team"].(map[string]any); pt["id"].(float64) != float64(teamB.ID) || pt["name"] != "team-b" {
		t.Fatalf("peer_team = %v", pv["peer_team"])
	}
	if pn := pv["peer_network"].(map[string]any); pn["id"] != "net-b" || pn["vnet_placement"] != "10.240.32.0/20" {
		t.Fatalf("peer_network = %v", pv["peer_network"])
	}
	if pv["peer"].(map[string]any)["id"] != "net-b" {
		t.Fatalf("compat peer = %v", pv["peer"])
	}

	// 重复（含反向 canonical）-> 409。
	if code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"net-b","target_team_id":`+itoa(teamB.ID)+`}`); code != http.StatusConflict || body["error"] != "peering_exists" {
		t.Fatalf("duplicate cross-team create = %d %v", code, body)
	}
	if code, body := doJSON(t, bcli, http.MethodPost, env.srv.URL+"/v1/networks/net-b/peerings",
		`{"target_network":"net-a","target_team_id":`+itoa(env.team.ID)+`}`); code != http.StatusConflict || body["error"] != "peering_exists" {
		t.Fatalf("reverse duplicate cross-team create = %d %v", code, body)
	}

	// 发起方团队不能接受/拒绝（store 限定目标团队）。
	if code, _ := do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/accept", ""); code != http.StatusNotFound {
		t.Fatalf("requester accept = %d, want 404", code)
	}
	if code, _ := do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pid)+"/reject", ""); code != http.StatusNotFound {
		t.Fatalf("requester reject = %d, want 404", code)
	}

	// 双方团队均可见 pending，direction 分别为 outgoing/incoming，且含 peer_*。
	teamView := func(client *http.Client, teamID uint64) map[string]any {
		t.Helper()
		code, body := doJSON(t, client, http.MethodGet,
			env.srv.URL+"/v1/teams/"+itoa(teamID)+"/peerings?status=pending", "")
		if code != http.StatusOK {
			t.Fatalf("team %d peerings = %d %v", teamID, code, body)
		}
		views, _ := body["peerings"].([]any)
		if len(views) != 1 {
			t.Fatalf("team %d pending = %v", teamID, body["peerings"])
		}
		return views[0].(map[string]any)
	}
	tvA := teamView(env.client, env.team.ID)
	if tvA["direction"] != "outgoing" || tvA["network_a"] == nil || tvA["network_b"] == nil {
		t.Fatalf("team A view = %v", tvA)
	}
	if pt := tvA["peer_team"].(map[string]any); pt["id"].(float64) != float64(teamB.ID) {
		t.Fatalf("team A peer_team = %v", tvA["peer_team"])
	}
	if pn := tvA["peer_network"].(map[string]any); pn["id"] != "net-b" {
		t.Fatalf("team A peer_network = %v", tvA["peer_network"])
	}
	tvB := teamView(bcli, teamB.ID)
	if tvB["direction"] != "incoming" {
		t.Fatalf("team B view = %v", tvB)
	}
	if pt := tvB["peer_team"].(map[string]any); pt["id"].(float64) != float64(env.team.ID) {
		t.Fatalf("team B peer_team = %v", tvB["peer_team"])
	}
	if pn := tvB["peer_network"].(map[string]any); pn["id"] != "net-a" {
		t.Fatalf("team B peer_network = %v", tvB["peer_network"])
	}

	// 目标团队 owner 接受 -> active。
	code, body = doJSON(t, bcli, http.MethodPost,
		env.srv.URL+"/v1/teams/"+itoa(teamB.ID)+"/peerings/"+itoa(pid)+"/accept", "")
	if code != http.StatusOK {
		t.Fatalf("target accept = %d %v", code, body)
	}
	av := body["peering"].(map[string]any)
	if av["status"] != "active" || av["direction"] != "incoming" {
		t.Fatalf("accepted cross-team view = %v", av)
	}
	if code, body := doJSON(t, env.client, http.MethodGet,
		env.srv.URL+"/v1/networks/net-a/peerings", ""); code != http.StatusOK {
		t.Fatalf("network peerings = %d %v", code, body)
	} else if got := body["peerings"].([]any)[0].(map[string]any); got["peer_team"].(map[string]any)["id"].(float64) != float64(teamB.ID) {
		t.Fatalf("network peering peer_team = %v", got)
	}

	// 目标侧 owner 可撤销（任一侧）。
	if code, body := doJSON(t, bcli, http.MethodDelete,
		env.srv.URL+"/v1/networks/net-b/peerings/"+itoa(pid), ""); code != http.StatusOK ||
		body["peering"].(map[string]any)["status"] != "revoked" {
		t.Fatalf("target revoke = %d %v", code, body)
	}

	// 重新发起 -> 目标接受 -> 发起方撤销；再发起 -> 目标拒绝。
	recreate := func() uint64 {
		t.Helper()
		code, body := do(http.MethodPost, "/v1/networks/net-a/peerings",
			`{"target_network":"net-b","target_team_id":`+itoa(teamB.ID)+`}`)
		if code != http.StatusOK {
			t.Fatalf("recreate cross-team = %d %v", code, body)
		}
		return uint64(body["peering"].(map[string]any)["id"].(float64))
	}
	pid = recreate()
	if code, body := doJSON(t, bcli, http.MethodPost,
		env.srv.URL+"/v1/teams/"+itoa(teamB.ID)+"/peerings/"+itoa(pid)+"/accept", ""); code != http.StatusOK {
		t.Fatalf("re-accept = %d %v", code, body)
	}
	if code, body := do(http.MethodDelete, "/v1/networks/net-a/peerings/"+itoa(pid), ""); code != http.StatusOK ||
		body["peering"].(map[string]any)["status"] != "revoked" {
		t.Fatalf("requester revoke = %d %v", code, body)
	}
	pid = recreate()
	if code, body := doJSON(t, bcli, http.MethodPost,
		env.srv.URL+"/v1/teams/"+itoa(teamB.ID)+"/peerings/"+itoa(pid)+"/reject", ""); code != http.StatusOK ||
		body["peering"].(map[string]any)["status"] != "rejected" {
		t.Fatalf("target reject = %d %v", code, body)
	}

	// 审计：双方团队都记录 cross-team 的 request/accept/revoke/reject。
	wantActions := []string{"peering.request", "peering.accept", "peering.revoke", "peering.reject"}
	for _, tc := range []struct {
		name string
		id   uint64
	}{{"requester", env.team.ID}, {"target", teamB.ID}} {
		events, err := env.st.ListTeamAudit(context.Background(), tc.id, 500, 0)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, ev := range events {
			seen[ev.Action] = true
			if ev.Action == "peering.request" {
				if _, ok := ev.Detail["requester_team_id"]; !ok {
					t.Fatalf("%s audit detail missing requester_team_id: %+v", tc.name, ev.Detail)
				}
				if _, ok := ev.Detail["target_team_id"]; !ok {
					t.Fatalf("%s audit detail missing target_team_id: %+v", tc.name, ev.Detail)
				}
			}
		}
		for _, action := range wantActions {
			if !seen[action] {
				t.Fatalf("%s team audit missing %s (got %v)", tc.name, action, seen)
			}
		}
	}

	// 同团队行为保持不变：target_team_id=当前团队走同团队分支，owner 发起后
	// owner 接受；direction=internal。
	code, body = do(http.MethodPost, "/v1/networks/net-a/peerings",
		`{"target_network":"net-a2","target_team_id":`+itoa(env.team.ID)+`}`)
	if code != http.StatusOK {
		t.Fatalf("same-team create = %d %v", code, body)
	}
	pidSame := uint64(body["peering"].(map[string]any)["id"].(float64))
	code, body = do(http.MethodPost, "/v1/teams/"+itoa(env.team.ID)+"/peerings/"+itoa(pidSame)+"/accept", "")
	if code != http.StatusOK || body["peering"].(map[string]any)["status"] != "active" {
		t.Fatalf("same-team accept = %d %v", code, body)
	}
	code, body = do(http.MethodGet, "/v1/teams/"+itoa(env.team.ID)+"/peerings", "")
	if code != http.StatusOK {
		t.Fatalf("same-team list = %d %v", code, body)
	}
	var internal map[string]any
	for _, raw := range body["peerings"].([]any) {
		v := raw.(map[string]any)
		if uint64(v["id"].(float64)) == pidSame {
			internal = v
		}
	}
	if internal == nil || internal["direction"] != "internal" {
		t.Fatalf("same-team direction = %v", internal)
	}
}
