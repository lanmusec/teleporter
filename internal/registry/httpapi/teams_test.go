package httpapi

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

func addTeamUser(t *testing.T, st store.Store, teamID uint64, username string, role store.TeamRole) store.User {
	t.Helper()
	u := mustCreateUser(t, st, username, username+"@example.com", true)
	if err := st.AddTeamMember(context.Background(), teamID, u.ID, role); err != nil {
		t.Fatalf("add %s: %v", username, err)
	}
	return u
}

func TestTeamCreateAndSwitch(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	// 已有 1 个团队；再建 2 个（含个人团队上限 3）。
	for i := 0; i < 2; i++ {
		code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/teams",
			fmt.Sprintf(`{"name":"Org %d"}`, i))
		if code != http.StatusOK {
			t.Fatalf("create team %d = %d %v", i, code, body)
		}
		active, _ := body["active_team"].(map[string]any)
		if active["kind"] != "org" || active["role"] != "owner" {
			t.Fatalf("active_team = %v", body["active_team"])
		}
	}
	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("me = %d", code)
	}
	if teams, _ := body["teams"].([]any); len(teams) != 3 {
		t.Fatalf("teams = %v", body["teams"])
	}
	// 第 4 个团队 → 409 limit_exceeded。
	code, body = doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/teams", `{"name":"Too many"}`)
	if code != http.StatusConflict || body["error"] != "limit_exceeded" {
		t.Fatalf("4th team = %d %v", code, body)
	}

	// private 建团队关闭。
	priv := newAuthedEnv(t, ModePrivate)
	if code, _ := doJSON(t, priv.client, http.MethodPost, priv.srv.URL+"/v1/teams", `{"name":"x"}`); code != http.StatusForbidden {
		t.Fatalf("private create team = %d, want 403", code)
	}
}

func TestTeamTransferAndLeave(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	bob := addTeamUser(t, env.st, env.team.ID, "bob", store.RoleAdmin)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)

	// owner 改名；admin 无权。
	if code, _ := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/teams/"+itoa(env.team.ID), `{"name":"Renamed"}`); code != http.StatusOK {
		t.Fatalf("owner rename = %d", code)
	}
	if code, _ := doJSON(t, bobClient, http.MethodPut, env.srv.URL+"/v1/teams/"+itoa(env.team.ID), `{"name":"Nope"}`); code != http.StatusForbidden {
		t.Fatalf("admin rename = %d, want 403", code)
	}

	// 移交：先降旧 owner 再升目标。
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/transfer-owner",
		`{"user_id":`+itoa(bob.ID)+`}`)
	if code != http.StatusOK {
		t.Fatalf("transfer = %d %v", code, body)
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("me after transfer = %d", code)
	}
	if active, _ := body["active_team"].(map[string]any); active["role"] != "admin" {
		t.Fatalf("former owner role = %v", active["role"])
	}
	code, body = doJSON(t, bobClient, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("bob me = %d", code)
	}
	if active, _ := body["active_team"].(map[string]any); active["role"] != "owner" {
		t.Fatalf("new owner role = %v", active["role"])
	}

	// 新 owner 不可自移除；也不能被旧 owner（现 admin）移除。
	if code, _ := doJSON(t, bobClient, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/members/"+itoa(bob.ID), ""); code != http.StatusForbidden {
		t.Fatalf("owner self-remove = %d, want 403", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/members/"+itoa(bob.ID), ""); code != http.StatusForbidden {
		t.Fatalf("admin remove owner = %d, want 403", code)
	}

	// 移交后原 owner（admin）可离开；其会话被撤销。
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/members/"+itoa(env.user.ID), ""); code != http.StatusOK {
		t.Fatalf("former owner leave = %d", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("former owner me after leave = %d, want 401", code)
	}
}

func TestOwnerImmutable(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	member := addTeamUser(t, env.st, env.team.ID, "member", store.RoleViewer)
	base := env.srv.URL + "/v1/teams/" + itoa(env.team.ID) + "/members/"

	if code, body := doJSON(t, env.client, http.MethodPut, base+itoa(env.user.ID), `{"role":"admin"}`); code != http.StatusForbidden || body["error"] != "owner_immutable" {
		t.Fatalf("demote owner = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodDelete, base+itoa(env.user.ID), ""); code != http.StatusForbidden || body["error"] != "owner_immutable" {
		t.Fatalf("remove owner = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodPut, base+itoa(member.ID), `{"role":"owner"}`); code != http.StatusBadRequest || body["error"] != "invalid_role" {
		t.Fatalf("promote via role = %d %v", code, body)
	}
	// 目标须为团队成员。
	if code, _ := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/transfer-owner", `{"user_id":9999}`); code != http.StatusNotFound {
		t.Fatalf("transfer unknown = %d, want 404", code)
	}
	// 禁用成员不能接任 owner。
	fresh := addTeamUser(t, env.st, env.team.ID, "disabled", store.RoleAdmin)
	if err := env.st.SetUserDisabled(context.Background(), fresh.ID, true); err != nil {
		t.Fatal(err)
	}
	if code, _ := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/transfer-owner", `{"user_id":`+itoa(fresh.ID)+`}`); code != http.StatusBadRequest {
		t.Fatalf("transfer disabled = %d, want 400", code)
	}
}

func TestRBACMatrix(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "base", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.PutKnownPeer(context.Background(), store.KnownPeer{PeerID: "peer-rbac", NetworkUID: mustNetworkUID(t, env.st, env.team.ID, "base")}); err != nil {
		t.Fatal(err)
	}

	clients := map[store.TeamRole]*http.Client{store.RoleOwner: env.client}
	for _, role := range []store.TeamRole{store.RoleAdmin, store.RoleOperator, store.RoleViewer} {
		u := addTeamUser(t, env.st, env.team.ID, "rbac-"+string(role), role)
		c, _ := loginAs(t, env.srv, "rbac-"+string(role), testPassword)
		clients[role] = c
		_ = u
	}

	type kase struct {
		name   string
		method string
		path   string
		body   string
		allow  map[store.TeamRole]bool
	}
	op := map[store.TeamRole]bool{store.RoleOwner: true, store.RoleAdmin: true, store.RoleOperator: true}
	admin := map[store.TeamRole]bool{store.RoleOwner: true, store.RoleAdmin: true}
	owner := map[store.TeamRole]bool{store.RoleOwner: true}
	all := map[store.TeamRole]bool{store.RoleOwner: true, store.RoleAdmin: true, store.RoleOperator: true, store.RoleViewer: true}
	cases := []kase{
		{"list networks", http.MethodGet, "/v1/networks", "", all},
		{"create network", http.MethodPost, "/v1/networks", `{"id":"rbac-net"}`, op},
		{"create token", http.MethodPost, "/v1/tokens", `{"network":"base","ttl_sec":60,"uses":1}`, op},
		{"write acl", http.MethodPost, "/v1/networks/base/acl", `{"source_vnet":"*","dest_vnet":"*","protocol":"icmp"}`, op},
		{"node override", http.MethodPut, "/v1/networks/base/nodes/peer-rbac/config", `{"renew_interval_sec":30}`, op},
		{"network config", http.MethodPut, "/v1/networks/base/config", `{"renew_interval_sec":5,"tun_mtu":1400,"max_reservations":4096,"circuit_duration_sec":120,"circuit_data_bytes":1}`, admin},
		{"relay config", http.MethodPut, "/v1/relays/config", `{"region":"x","max_reservations":1,"circuit_duration_sec":1,"circuit_data_bytes":1}`, admin},
		{"rename team", http.MethodPut, "/v1/teams/" + itoa(env.team.ID), `{"name":"RBAC"}`, owner},
		{"members list", http.MethodGet, "/v1/teams/" + itoa(env.team.ID) + "/members", "", all},
		{"private create user", http.MethodPost, "/v1/users", `{"username":"created","password":"password123","role":"viewer"}`, owner},
	}
	for _, k := range cases {
		for role, client := range clients {
			body := k.body
			if k.name == "create network" {
				body = `{"id":"rbac-` + string(role) + `"}`
			}
			if k.name == "private create user" {
				body = `{"username":"created-` + string(role) + `","password":"password123","role":"viewer"}`
			}
			code, resp := doJSON(t, client, k.method, env.srv.URL+k.path, body)
			if k.allow[role] {
				if code != http.StatusOK {
					t.Fatalf("%s as %s = %d %v, want 200", k.name, role, code, resp)
				}
			} else if code != http.StatusForbidden {
				t.Fatalf("%s as %s = %d %v, want 403", k.name, role, code, resp)
			}
		}
	}
}

func TestCrossTeamIsolation(t *testing.T) {
	st, userA, teamA := seedOwnerStore(t)
	userB := mustCreateUser(t, st, "boss", "boss@example.com", true)
	teamB := mustCreateTeam(t, st, userB.ID, "team-b", store.TeamOrg)
	ctx := context.Background()
	if err := st.CreateNetwork(ctx, store.Network{ID: "shared", Name: "A-net", TeamID: teamA.ID}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "shared", Name: "B-net", TeamID: teamB.ID}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "secret", Name: "B-secret", TeamID: teamB.ID}); err != nil {
		t.Fatal(err)
	}
	netB, _ := st.GetNetworkByTeamAndID(ctx, teamB.ID, "secret")
	if err := st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-b", NetworkUID: netB.UID}); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, st, AuthConfig{Mode: ModeSaaS})
	clientA, _ := loginAs(t, srv, userA.Username, testPassword)
	clientB, _ := loginAs(t, srv, userB.Username, testPassword)

	// 同名 slug 只解析到自己团队。
	code, body := doJSON(t, clientA, http.MethodGet, srv.URL+"/v1/networks", "")
	if code != http.StatusOK {
		t.Fatalf("A list = %d", code)
	}
	nets, _ := body["networks"].([]any)
	if len(nets) != 1 || nets[0].(map[string]any)["name"] != "A-net" {
		t.Fatalf("A networks = %v", body["networks"])
	}
	code, body = doJSON(t, clientB, http.MethodGet, srv.URL+"/v1/networks", "")
	if code != http.StatusOK {
		t.Fatalf("B list = %d", code)
	}
	nets, _ = body["networks"].([]any)
	if len(nets) != 2 {
		t.Fatalf("B networks = %v", body["networks"])
	}

	// B 独有的网络 slug 对 A → 404。
	if code, _ := doJSON(t, clientA, http.MethodGet, srv.URL+"/v1/networks/secret/nodes", ""); code != http.StatusNotFound {
		t.Fatalf("cross-team network = %d, want 404", code)
	}
	if code, _ := doJSON(t, clientA, http.MethodGet, srv.URL+"/v1/teams/"+itoa(teamB.ID)+"/members", ""); code != http.StatusNotFound {
		t.Fatalf("cross-team members = %d, want 404", code)
	}
	// 令牌列表隔离。
	if err := st.CreateToken(ctx, store.Token{
		ID: "tok-b", NetworkUID: netB.UID, CreatedBy: userB.ID,
		ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, []byte("hash-b")); err != nil {
		t.Fatal(err)
	}
	code, body = doJSON(t, clientA, http.MethodGet, srv.URL+"/v1/tokens", "")
	if code != http.StatusOK {
		t.Fatalf("A tokens = %d", code)
	}
	if toks, _ := body["tokens"].([]any); len(toks) != 0 {
		t.Fatalf("A sees foreign tokens: %v", body["tokens"])
	}
	// 删除 B 的令牌 → 404。
	if code, _ := doJSON(t, clientA, http.MethodDelete, srv.URL+"/v1/tokens/tok-b", ""); code != http.StatusNotFound {
		t.Fatalf("cross-team token delete = %d, want 404", code)
	}
}

func TestPrivateUsers(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/users",
		`{"username":"bob","email":"Bob@Example.com","password":"initial123","role":"operator"}`)
	if code != http.StatusOK {
		t.Fatalf("create user = %d %v", code, body)
	}
	u := body["user"].(map[string]any)
	bobID := uint64(u["id"].(float64))
	if u["email_verified"] != true || u["must_change_password"] != true || u["role"] != "operator" {
		t.Fatalf("created user = %v", u)
	}
	stored, _ := env.st.GetUserByID(context.Background(), bobID)
	if stored.Email != "bob@example.com" {
		t.Fatalf("email not normalized: %q", stored.Email)
	}
	if code, _ := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/users",
		`{"username":"bob","password":"initial123","role":"viewer"}`); code != http.StatusConflict {
		t.Fatalf("duplicate user = %d, want 409", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/users",
		`{"username":"own2","password":"initial123","role":"owner"}`); code != http.StatusBadRequest {
		t.Fatalf("create owner = %d, want 400", code)
	}

	bob, _ := loginAs(t, env.srv, "bob", "initial123")
	if code, _ := doJSON(t, bob, http.MethodGet, env.srv.URL+"/v1/networks", ""); code != http.StatusForbidden {
		t.Fatalf("must-change business = %d, want 403", code)
	}

	// 管理员重置密码：撤销其全部会话，并置 must_change_password。
	if code, body := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/users/"+itoa(bobID)+"/password", `{"password":"reset1234"}`); code != http.StatusOK {
		t.Fatalf("reset password = %d %v", code, body)
	}
	if code, _ := doJSON(t, bob, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("bob session after reset = %d, want 401", code)
	}
	bob, _ = loginAs(t, env.srv, "bob", "reset1234")
	code, body = doJSON(t, bob, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("bob me after reset = %d", code)
	}
	if u, _ := body["user"].(map[string]any); u["must_change_password"] != true {
		t.Fatalf("must_change after reset = %v", body["user"])
	}

	// 禁用/启用；会话立即失效；owner 不可被禁用。
	if code, _ := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/users/"+itoa(bobID)+"/disabled", `{"disabled":true}`); code != http.StatusOK {
		t.Fatalf("disable = %d", code)
	}
	if code, _ := doJSON(t, bob, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("disabled session = %d, want 401", code)
	}
	code, body = doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"bob","password":"reset1234"}`)
	if code != http.StatusUnauthorized || body["error"] != "account_disabled" {
		t.Fatalf("disabled login = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/users/"+itoa(env.user.ID)+"/disabled", `{"disabled":true}`); code != http.StatusForbidden {
		t.Fatalf("disable owner = %d, want 403", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/users/"+itoa(bobID)+"/disabled", `{"disabled":false}`); code != http.StatusOK {
		t.Fatalf("enable = %d", code)
	}

	// 列表包含 owner + bob。
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/users", "")
	if code != http.StatusOK {
		t.Fatalf("list users = %d", code)
	}
	if users, _ := body["users"].([]any); len(users) != 2 {
		t.Fatalf("users = %v", body["users"])
	}

	// saas：用户管理 404。
	saas := newAuthedEnv(t, ModeSaaS)
	if code, _ := doJSON(t, saas.client, http.MethodGet, saas.srv.URL+"/v1/users", ""); code != http.StatusNotFound {
		t.Fatalf("saas GET users = %d, want 404", code)
	}
	if code, _ := doJSON(t, saas.client, http.MethodPost, saas.srv.URL+"/v1/users",
		`{"username":"x","password":"password123","role":"viewer"}`); code != http.StatusNotFound {
		t.Fatalf("saas POST users = %d, want 404", code)
	}
}

func TestMemberRemovalRevokesResources(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "base", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	bob := addTeamUser(t, env.st, env.team.ID, "bob", store.RoleOperator)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	code, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/tokens",
		`{"network":"base","ttl_sec":60,"uses":1}`)
	if code != http.StatusOK {
		t.Fatalf("bob token = %d %v", code, body)
	}
	tokID := body["token"].(map[string]any)["id"].(string)

	if code, _ := doJSON(t, env.client, http.MethodDelete,
		env.srv.URL+"/v1/teams/"+itoa(env.team.ID)+"/members/"+itoa(bob.ID), ""); code != http.StatusOK {
		t.Fatalf("remove bob = %d", code)
	}
	if code, _ := doJSON(t, bobClient, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("bob session after removal = %d, want 401", code)
	}
	toks, _ := env.st.ListTokens(context.Background())
	for _, tok := range toks {
		if tok.ID == tokID {
			t.Fatalf("bob's enroll token still present: %+v", tok)
		}
	}
	// 无团队用户登录被拒绝（不产生悬空会话）。
	code, body = doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"bob","password":"password123"}`)
	if code != http.StatusForbidden || body["error"] != "no_team" {
		t.Fatalf("login without team = %d %v", code, body)
	}
}

func TestTeamDeleteRules(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	ctx := context.Background()
	personal := mustCreateTeam(t, env.st, env.user.ID, "personal-team", store.TeamPersonal)
	if code, body := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(personal.ID), ""); code != http.StatusBadRequest || body["error"] != "personal_team_immutable" {
		t.Fatalf("delete personal = %d %v", code, body)
	}

	withMember := mustCreateTeam(t, env.st, env.user.ID, "with-member", store.TeamOrg)
	addTeamUser(t, env.st, withMember.ID, "member2", store.RoleViewer)
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(withMember.ID), ""); code != http.StatusConflict {
		t.Fatalf("delete with members = %d, want 409", code)
	}

	withNet := mustCreateTeam(t, env.st, env.user.ID, "with-net", store.TeamOrg)
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "n", TeamID: withNet.ID}); err != nil {
		t.Fatal(err)
	}
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(withNet.ID), ""); code != http.StatusConflict {
		t.Fatalf("delete with networks = %d, want 409", code)
	}

	empty := mustCreateTeam(t, env.st, env.user.ID, "empty-team", store.TeamOrg)
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(empty.ID), ""); code != http.StatusOK {
		t.Fatalf("delete empty team = %d, want 200", code)
	}

	// 存在未使用邀请 → 409；撤销邀请后可删除。
	withInvite := mustCreateTeam(t, env.st, env.user.ID, "with-invite", store.TeamOrg)
	invHash := sha256.Sum256([]byte("team-delete-invite"))
	if _, err := env.st.CreateTeamInvite(ctx, store.TeamInvite{
		TeamID: withInvite.ID, Role: store.RoleViewer, UsesLeft: 1,
		ExpiresAt: time.Now().Add(time.Hour), CreatedBy: env.user.ID,
	}, invHash[:]); err != nil {
		t.Fatal(err)
	}
	if code, body := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(withInvite.ID), ""); code != http.StatusConflict || body["error"] != "team_not_empty" {
		t.Fatalf("delete with invite = %d %v, want 409", code, body)
	}
	if _, err := env.st.DeleteTeamInvitesCreatedBy(ctx, withInvite.ID, env.user.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := doJSON(t, env.client, http.MethodDelete, env.srv.URL+"/v1/teams/"+itoa(withInvite.ID), ""); code != http.StatusOK {
		t.Fatalf("delete after invite revoke = %d, want 200", code)
	}

	// private：默认（唯一）团队不可删除。
	priv := newAuthedEnv(t, ModePrivate)
	if code, body := doJSON(t, priv.client, http.MethodDelete, priv.srv.URL+"/v1/teams/"+itoa(priv.team.ID), ""); code != http.StatusForbidden || body["error"] != "team_deletion_disabled" {
		t.Fatalf("private delete team = %d %v, want 403", code, body)
	}
}

func TestSaaSNetworkCap(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	for i := 0; i < maxNetworksPerTeam; i++ {
		code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks",
			fmt.Sprintf(`{"id":"cap-%d"}`, i))
		if code != http.StatusOK {
			t.Fatalf("create network %d = %d %v", i, code, body)
		}
	}
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks", `{"id":"cap-over"}`)
	if code != http.StatusConflict || body["error"] != "limit_exceeded" {
		t.Fatalf("11th network = %d %v", code, body)
	}
	// private 不启用上限：同 store 换成 private 模式不现实；store 单测覆盖。
}

func mustNetworkUID(t *testing.T, st store.Store, teamID uint64, id string) uint64 {
	t.Helper()
	n, err := st.GetNetworkByTeamAndID(context.Background(), teamID, id)
	if err != nil {
		t.Fatal(err)
	}
	return n.UID
}

// TestDisableRevokesCreatedCredentials 账号禁用应同时撤销该用户在所有团队中
// 创建的 enroll token / 邀请，并立即撤销会话。
func TestDisableRevokesCreatedCredentials(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	ctx := context.Background()
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "base", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	bob := addTeamUser(t, env.st, env.team.ID, "bob", store.RoleOperator)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	code, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/tokens",
		`{"network":"base","ttl_sec":3600,"uses":1}`)
	if code != http.StatusOK {
		t.Fatalf("bob token = %d %v", code, body)
	}
	createdTok := body["token"].(map[string]any)["id"].(string)

	// 第二个团队：验证禁用会遍历该用户加入的所有团队。
	team2 := mustCreateTeam(t, env.st, env.user.ID, "team-two", store.TeamOrg)
	if err := env.st.AddTeamMember(ctx, team2.ID, bob.ID, store.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "net-two", TeamID: team2.ID}); err != nil {
		t.Fatal(err)
	}
	net2 := mustNetworkUID(t, env.st, team2.ID, "net-two")
	tokenHash := sha256.Sum256([]byte("disable-direct-token"))
	if err := env.st.CreateToken(ctx, store.Token{
		ID: "disable-direct-token", NetworkUID: net2, CreatedBy: bob.ID,
		ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, tokenHash[:]); err != nil {
		t.Fatal(err)
	}
	for i, tid := range []uint64{env.team.ID, team2.ID} {
		h := sha256.Sum256([]byte(fmt.Sprintf("disable-invite-%d", i)))
		if _, err := env.st.CreateTeamInvite(ctx, store.TeamInvite{
			TeamID: tid, Role: store.RoleViewer, UsesLeft: 1,
			ExpiresAt: time.Now().Add(time.Hour), CreatedBy: bob.ID,
		}, h[:]); err != nil {
			t.Fatal(err)
		}
	}

	code, body = doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/users/"+itoa(bob.ID)+"/disabled", `{"disabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("disable bob = %d %v", code, body)
	}
	if code, _ := doJSON(t, bobClient, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("bob session after disable = %d, want 401", code)
	}
	toks, _ := env.st.ListTokens(ctx)
	for _, tok := range toks {
		if tok.CreatedBy == bob.ID {
			t.Fatalf("bob's enroll token still present after disable: %+v", tok)
		}
		if tok.ID == createdTok {
			t.Fatalf("API-created token still present after disable: %+v", tok)
		}
	}
	for _, tid := range []uint64{env.team.ID, team2.ID} {
		if n, err := env.st.CountTeamInvites(ctx, tid); err != nil || n != 0 {
			t.Fatalf("team %d invites after disable = %d, %v; want 0", tid, n, err)
		}
	}
	// owner 仍不可被禁用。
	if code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/users/"+itoa(env.user.ID)+"/disabled", `{"disabled":true}`); code != http.StatusForbidden || body["error"] != "owner_immutable" {
		t.Fatalf("disable owner = %d %v, want 403", code, body)
	}
	// 重新启用走普通路径。
	if code, _ := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/users/"+itoa(bob.ID)+"/disabled", `{"disabled":false}`); code != http.StatusOK {
		t.Fatalf("re-enable bob = %d, want 200", code)
	}
}

// TestRoleDemotionRevokesCredentials 校验降级回收策略：
// admin→operator 仅撤销邀请；降为 viewer 再撤销 enroll token。
func TestRoleDemotionRevokesCredentials(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	ctx := context.Background()
	if err := env.st.CreateNetwork(ctx, store.Network{ID: "base", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	bob := addTeamUser(t, env.st, env.team.ID, "bob", store.RoleAdmin)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	code, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/tokens",
		`{"network":"base","ttl_sec":3600,"uses":1}`)
	if code != http.StatusOK {
		t.Fatalf("bob token = %d %v", code, body)
	}
	tok1 := body["token"].(map[string]any)["id"].(string)

	seedInvite := func(tag string) {
		t.Helper()
		h := sha256.Sum256([]byte(tag))
		if _, err := env.st.CreateTeamInvite(ctx, store.TeamInvite{
			TeamID: env.team.ID, Role: store.RoleViewer, UsesLeft: 1,
			ExpiresAt: time.Now().Add(time.Hour), CreatedBy: bob.ID,
		}, h[:]); err != nil {
			t.Fatal(err)
		}
	}
	tokenExists := func(id string) bool {
		t.Helper()
		toks, err := env.st.ListTokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, tok := range toks {
			if tok.ID == id {
				return true
			}
		}
		return false
	}
	memberURL := env.srv.URL + "/v1/teams/" + itoa(env.team.ID) + "/members/" + itoa(bob.ID)

	seedInvite("demote-invite-admin")
	if code, _ := doJSON(t, env.client, http.MethodPut, memberURL, `{"role":"operator"}`); code != http.StatusOK {
		t.Fatalf("admin->operator = %d, want 200", code)
	}
	if !tokenExists(tok1) {
		t.Fatal("admin→operator must NOT revoke enroll tokens")
	}
	if n, err := env.st.CountTeamInvites(ctx, env.team.ID); err != nil || n != 0 {
		t.Fatalf("invites after admin→operator = %d, %v; want 0", n, err)
	}

	seedInvite("demote-invite-viewer")
	code, body = doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/tokens",
		`{"network":"base","ttl_sec":3600,"uses":1}`)
	if code != http.StatusOK {
		t.Fatalf("bob token #2 = %d %v", code, body)
	}
	tok2 := body["token"].(map[string]any)["id"].(string)
	if code, _ := doJSON(t, env.client, http.MethodPut, memberURL, `{"role":"viewer"}`); code != http.StatusOK {
		t.Fatalf("operator->viewer = %d, want 200", code)
	}
	if tokenExists(tok1) || tokenExists(tok2) {
		t.Fatal("demotion to viewer must revoke all enroll tokens created by the member")
	}
	if n, err := env.st.CountTeamInvites(ctx, env.team.ID); err != nil || n != 0 {
		t.Fatalf("invites after demotion to viewer = %d, %v; want 0", n, err)
	}
}

// TestTokenViewContract 校验令牌 API 视图包含控制台契约字段：
// network（团队内 slug）、created_by（id）、created_by_username。
func TestTokenViewContract(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	if err := env.st.CreateNetwork(context.Background(), store.Network{ID: "base", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/tokens",
		`{"network":"base","ttl_sec":3600,"uses":2}`)
	if code != http.StatusOK {
		t.Fatalf("create token = %d %v", code, body)
	}
	if body["plaintext"] == nil {
		t.Fatal("plaintext missing on create")
	}
	tok := body["token"].(map[string]any)
	if tok["network"] != "base" {
		t.Fatalf("token.network = %v, want base", tok["network"])
	}
	if tok["created_by"] != float64(env.user.ID) || tok["created_by_username"] != "admin" {
		t.Fatalf("token creator = %v / %v", tok["created_by"], tok["created_by_username"])
	}
	if tok["uses_left"] != float64(2) {
		t.Fatalf("token usage fields = %v", tok)
	}

	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/tokens", "")
	if code != http.StatusOK {
		t.Fatalf("list tokens = %d", code)
	}
	toks := body["tokens"].([]any)
	if len(toks) != 1 {
		t.Fatalf("tokens = %v", body["tokens"])
	}
	got := toks[0].(map[string]any)
	if got["network"] != "base" || got["created_by"] != float64(env.user.ID) ||
		got["created_by_username"] != "admin" || got["id"] != tok["id"] {
		t.Fatalf("listed token view = %v", got)
	}
}
