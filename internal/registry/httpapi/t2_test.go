package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

// —— T2 helpers ——

func doBearer(t *testing.T, client *http.Client, method, url, token, body string) (int, map[string]any) {
	t.Helper()
	if client == nil {
		client = http.DefaultClient
	}
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	// 故意不设置 Origin：Bearer 不应受 CSRF Origin 约束。
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	return resp.StatusCode, m
}

func extractLinkToken(body, prefix string) string {
	i := strings.Index(body, prefix)
	if i < 0 {
		return ""
	}
	rest := body[i+len(prefix):]
	if j := strings.IndexAny(rest, "\r\n \t"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// waitFor 轮询等待异步副作用（如异步邮件），仅用于测试。
func waitFor(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func createInviteAPI(t *testing.T, client *http.Client, srvURL string, teamID uint64, body string) (int, map[string]any) {
	t.Helper()
	return doJSON(t, client, http.MethodPost, fmt.Sprintf("%s/v1/teams/%d/invites", srvURL, teamID), body)
}

func inviteToken(t *testing.T, body map[string]any) string {
	t.Helper()
	s, _ := body["token"].(string)
	if s == "" {
		t.Fatalf("missing invite token: %v", body)
	}
	return s
}

func inviteList(t *testing.T, st store.Store, teamID uint64) []store.TeamInvite {
	t.Helper()
	invites, err := st.ListTeamInvites(context.Background(), teamID)
	if err != nil {
		t.Fatal(err)
	}
	return invites
}

func mustAddMember(t *testing.T, st store.Store, teamID, userID uint64, role store.TeamRole) {
	t.Helper()
	if err := st.AddTeamMember(context.Background(), teamID, userID, role); err != nil {
		t.Fatalf("add member: %v", err)
	}
}

func mustCreatePersonalTeam(t *testing.T, st store.Store, userID uint64, slug string) store.Team {
	t.Helper()
	return mustCreateTeam(t, st, userID, slug, store.TeamPersonal)
}

func createAPIToken(t *testing.T, client *http.Client, srvURL, name string) map[string]any {
	t.Helper()
	code, body := doJSON(t, client, http.MethodPost, srvURL+"/v1/auth/api-tokens",
		`{"name":`+quote(name)+`}`)
	if code != http.StatusOK {
		t.Fatalf("create api token = %d %v", code, body)
	}
	return body
}

func auditEvents(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	raw, _ := body["events"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, e := range raw {
		m, _ := e.(map[string]any)
		out = append(out, m)
	}
	return out
}

func hasAction(events []map[string]any, action string) bool {
	for _, e := range events {
		if e["action"] == action {
			return true
		}
	}
	return false
}

// —— 邀请 ——

func TestInviteLifecycleAndRoleCaps(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	bob := mustCreateUser(t, env.st, "bob", "bob@example.com", true)
	mustCreatePersonalTeam(t, env.st, bob.ID, "bob-personal")
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)

	// owner 可授 admin/operator/viewer。
	code, body := createInviteAPI(t, env.client, env.srv.URL, env.team.ID,
		`{"role":"operator","uses":2,"ttl_sec":3600}`)
	if code != http.StatusOK {
		t.Fatalf("create invite = %d %v", code, body)
	}
	inv, _ := body["invite"].(map[string]any)
	if inv["role"] != "operator" || inv["uses_left"].(float64) != 2 || inv["created_by_username"] != "admin" {
		t.Fatalf("invite view = %v", inv)
	}
	token := inviteToken(t, body)
	if !strings.HasPrefix(token, "ol-inv-") {
		t.Fatalf("invite token prefix = %q", token)
	}
	// 列表可见且不含明文。
	code, body = doJSON(t, env.client, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/invites", env.srv.URL, env.team.ID), "")
	if code != http.StatusOK {
		t.Fatalf("list invites = %d %v", code, body)
	}
	list, _ := body["invites"].([]any)
	if len(list) != 1 {
		t.Fatalf("invites = %v", body)
	}

	// admin 仅可授 operator/viewer。
	alice := mustCreateUser(t, env.st, "alice", "alice@example.com", true)
	mustAddMember(t, env.st, env.team.ID, alice.ID, store.RoleAdmin)
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	if code, body := createInviteAPI(t, aliceClient, env.srv.URL, env.team.ID, `{"role":"operator"}`); code != http.StatusOK {
		t.Fatalf("admin create operator invite = %d %v", code, body)
	}
	if code, body := createInviteAPI(t, aliceClient, env.srv.URL, env.team.ID, `{"role":"admin"}`); code != http.StatusBadRequest || body["error"] != "invalid_role" {
		t.Fatalf("admin create admin invite = %d %v, want 400 invalid_role", code, body)
	}
	if code, body := createInviteAPI(t, aliceClient, env.srv.URL, env.team.ID, `{"role":"owner"}`); code != http.StatusBadRequest || body["error"] != "invalid_role" {
		t.Fatalf("admin create owner invite = %d %v, want 400 invalid_role", code, body)
	}

	// 接受邀请：入队 + 切换 active_team + 原子扣减 uses。
	code, body = doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/auth/accept-invite",
		`{"token":`+quote(token)+`}`)
	if code != http.StatusOK {
		t.Fatalf("accept invite = %d %v", code, body)
	}
	active, _ := body["active_team"].(map[string]any)
	if active["id"].(float64) != float64(env.team.ID) || active["role"] != "operator" {
		t.Fatalf("accept active_team = %v", body["active_team"])
	}
	if invites := inviteList(t, env.st, env.team.ID); len(invites) == 0 || invites[0].UsesLeft != 1 {
		t.Fatalf("invite uses after accept = %+v", invites)
	}
	// 入队后 bob 为 operator：不能查看/创建邀请。
	if code, _ := doJSON(t, bobClient, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/invites", env.srv.URL, env.team.ID), ""); code != http.StatusForbidden {
		t.Fatalf("operator list invites = %d, want 403", code)
	}
	if code, _ := createInviteAPI(t, bobClient, env.srv.URL, env.team.ID, `{"role":"viewer"}`); code != http.StatusForbidden {
		t.Fatalf("operator create invite = %d, want 403", code)
	}
	// 已是成员：幂等成功且不再扣减。
	code, body = doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/auth/accept-invite",
		`{"token":`+quote(token)+`}`)
	if code != http.StatusOK {
		t.Fatalf("accept invite idempotent = %d %v", code, body)
	}
	if invites := inviteList(t, env.st, env.team.ID); invites[0].UsesLeft != 1 {
		t.Fatalf("idempotent accept changed uses = %+v", invites)
	}
	// 无效令牌。
	if code, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/auth/accept-invite",
		`{"token":"ol-inv-nope"}`); code != http.StatusBadRequest || body["error"] != "invalid_token" {
		t.Fatalf("accept invalid = %d %v", code, body)
	}
}

func TestInvitePendingCap(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	// saas 待用邀请上限 20。
	for i := 0; i < maxPendingInvitesPerTeam; i++ {
		code, body := createInviteAPI(t, env.client, env.srv.URL, env.team.ID, `{"role":"viewer"}`)
		if code != http.StatusOK {
			t.Fatalf("invite %d = %d %v", i, code, body)
		}
	}
	code, body := createInviteAPI(t, env.client, env.srv.URL, env.team.ID, `{"role":"viewer"}`)
	if code != http.StatusConflict || body["error"] != "limit_exceeded" {
		t.Fatalf("21st invite = %d %v, want 409 limit_exceeded", code, body)
	}
	// 吊销后可再创建。
	invites := inviteList(t, env.st, env.team.ID)
	if code, body := doJSON(t, env.client, http.MethodDelete,
		fmt.Sprintf("%s/v1/teams/%d/invites/%d", env.srv.URL, env.team.ID, invites[0].ID), ""); code != http.StatusOK {
		t.Fatalf("revoke invite = %d %v", code, body)
	}
	if code, body := createInviteAPI(t, env.client, env.srv.URL, env.team.ID, `{"role":"viewer"}`); code != http.StatusOK {
		t.Fatalf("invite after revoke = %d %v", code, body)
	}

	// private 不启用上限：同一个用户可继续创建。
	priv := newAuthedEnv(t, ModePrivate)
	for i := 0; i < maxPendingInvitesPerTeam+1; i++ {
		if code, body := createInviteAPI(t, priv.client, priv.srv.URL, priv.team.ID, `{"role":"viewer"}`); code != http.StatusOK {
			t.Fatalf("private invite %d = %d %v", i, code, body)
		}
	}
}

func TestInviteExpiryExhaustedAndTeamCap(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	bob := mustCreateUser(t, env.st, "bob", "bob@example.com", true)
	mustCreatePersonalTeam(t, env.st, bob.ID, "bob-personal")
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carol := mustCreateUser(t, env.st, "carol", "carol@example.com", true)
	mustCreatePersonalTeam(t, env.st, carol.ID, "carol-personal")
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)

	expiredRaw := "ol-inv-expired-test"
	expiredSum := sha256.Sum256([]byte(expiredRaw))
	if _, err := env.st.CreateTeamInvite(context.Background(), store.TeamInvite{
		TeamID: env.team.ID, Role: store.RoleViewer, UsesLeft: 1,
		ExpiresAt: time.Now().Add(-time.Hour), CreatedBy: env.user.ID, CreatedAt: time.Now(),
	}, expiredSum[:]); err != nil {
		t.Fatal(err)
	}
	if code, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/auth/accept-invite",
		`{"token":`+quote(expiredRaw)+`}`); code != http.StatusBadRequest || body["error"] != "expired" {
		t.Fatalf("accept expired = %d %v", code, body)
	}

	code, body := createInviteAPI(t, env.client, env.srv.URL, env.team.ID, `{"role":"viewer","uses":1}`)
	if code != http.StatusOK {
		t.Fatalf("create uses-1 invite = %d %v", code, body)
	}
	oneUse := inviteToken(t, body)
	if code, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/auth/accept-invite",
		`{"token":`+quote(oneUse)+`}`); code != http.StatusOK {
		t.Fatalf("accept uses-1 = %d %v", code, body)
	}
	if code, body := doJSON(t, carolClient, http.MethodPost, env.srv.URL+"/v1/auth/accept-invite",
		`{"token":`+quote(oneUse)+`}`); code != http.StatusBadRequest || body["error"] != "exhausted" {
		t.Fatalf("accept exhausted = %d %v", code, body)
	}

	// 接受时团队数上限（saas ≤3，个人团队计入）。
	dave := mustCreateUser(t, env.st, "dave", "dave@example.com", true)
	mustCreatePersonalTeam(t, env.st, dave.ID, "dave-personal")
	mustCreateTeam(t, env.st, dave.ID, "dave-team2", store.TeamOrg)
	mustCreateTeam(t, env.st, dave.ID, "dave-team3", store.TeamOrg)
	daveClient, _ := loginAs(t, env.srv, "dave", testPassword)
	code, body = createInviteAPI(t, env.client, env.srv.URL, env.team.ID, `{"role":"viewer"}`)
	if code != http.StatusOK {
		t.Fatalf("create cap invite = %d %v", code, body)
	}
	if code, body := doJSON(t, daveClient, http.MethodPost, env.srv.URL+"/v1/auth/accept-invite",
		`{"token":`+quote(inviteToken(t, body))+`}`); code != http.StatusConflict || body["error"] != "limit_exceeded" {
		t.Fatalf("accept over team cap = %d %v, want 409 limit_exceeded", code, body)
	}
}

func TestInviteUsesAndTTLValidation(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	for _, payload := range []string{
		`{"role":"viewer","uses":21}`,
		`{"role":"viewer","ttl_sec":60}`, `{"role":"viewer","ttl_sec":2592001}`,
		`{"role":"owner"}`, `{"role":"nope"}`,
	} {
		if code, _ := createInviteAPI(t, env.client, env.srv.URL, env.team.ID, payload); code != http.StatusBadRequest {
			t.Fatalf("invite payload %s = %d, want 400", payload, code)
		}
	}
	// 默认 uses=1 / ttl=7d。
	code, body := createInviteAPI(t, env.client, env.srv.URL, env.team.ID, `{"role":"viewer"}`)
	if code != http.StatusOK {
		t.Fatalf("default invite = %d %v", code, body)
	}
	inv, _ := body["invite"].(map[string]any)
	if inv["uses_left"].(float64) != 1 {
		t.Fatalf("default uses = %v", inv)
	}
	exp, err := time.Parse(time.RFC3339, inv["expires_at"].(string))
	if err != nil {
		t.Fatalf("expires_at = %v", inv["expires_at"])
	}
	if d := time.Until(exp); d < 6*24*time.Hour || d > 8*24*time.Hour {
		t.Fatalf("default ttl ~= %v, want 7d", d)
	}
}

// —— API Token + Bearer ——

func TestAPITokenCapAndLifecycle(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	var created []map[string]any
	for i := 0; i < maxAPITokensPerUserTeam; i++ {
		body := createAPIToken(t, env.client, env.srv.URL, fmt.Sprintf("tok-%d", i))
		plain, _ := body["plaintext"].(string)
		if !strings.HasPrefix(plain, "ol-api-") {
			t.Fatalf("plaintext = %q", plain)
		}
		created = append(created, body)
	}
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/api-tokens", `{"name":"over"}`)
	if code != http.StatusConflict || body["error"] != "limit_exceeded" {
		t.Fatalf("6th api token = %d %v, want 409 limit_exceeded", code, body)
	}
	// 列表（当前用户 + active team）。
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/api-tokens", "")
	if code != http.StatusOK {
		t.Fatalf("list api tokens = %d %v", code, body)
	}
	if toks, _ := body["tokens"].([]any); len(toks) != maxAPITokensPerUserTeam {
		t.Fatalf("tokens = %v", body["tokens"])
	}
	// 删除后可用 Bearer 立即失效。
	plain := created[0]["plaintext"].(string)
	tokView, _ := created[0]["token"].(map[string]any)
	tokID := uint64(tokView["id"].(float64))
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, ""); code != http.StatusOK {
		t.Fatalf("bearer before delete = %d", code)
	}
	if code, body := doJSON(t, env.client, http.MethodDelete,
		fmt.Sprintf("%s/v1/auth/api-tokens/%d", env.srv.URL, tokID), ""); code != http.StatusOK {
		t.Fatalf("delete api token = %d %v", code, body)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, ""); code != http.StatusUnauthorized {
		t.Fatalf("bearer after delete = %d, want 401", code)
	}

	// private 不启用上限。
	priv := newAuthedEnv(t, ModePrivate)
	for i := 0; i < maxAPITokensPerUserTeam+2; i++ {
		if code, body := doJSON(t, priv.client, http.MethodPost, priv.srv.URL+"/v1/auth/api-tokens",
			`{"name":"p"}`); code != http.StatusOK {
			t.Fatalf("private token %d = %d %v", i, code, body)
		}
	}
}

func TestBearerWhitelistPrecedenceAndRevocation(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	body := createAPIToken(t, env.client, env.srv.URL, "cli")
	plain := body["plaintext"].(string)

	// 业务资源：网络读写（无 Origin，验证 Bearer 豁免 CSRF）。
	if code, b := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, ""); code != http.StatusOK {
		t.Fatalf("bearer list networks = %d %v", code, b)
	}
	if code, b := doBearer(t, nil, http.MethodPost, env.srv.URL+"/v1/networks", plain,
		`{"id":"bearer-net","name":"Bearer"}`); code != http.StatusOK {
		t.Fatalf("bearer create network = %d %v", code, b)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/tokens", plain, ""); code != http.StatusOK {
		t.Fatalf("bearer list tokens = %d", code)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/relays", plain, ""); code != http.StatusOK {
		t.Fatalf("bearer relays list = %d", code)
	}
	// Bearer 的团队作用域 = 创建令牌时的 active team（不随 Cookie 切换）。
	second := mustCreateTeam(t, env.st, env.user.ID, "bearer-team2", store.TeamOrg)
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/switch-team",
		`{"team_id":`+itoa(second.ID)+`}`); code != http.StatusOK {
		t.Fatalf("switch to team2 = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks",
		`{"id":"team-b-net","name":"Team B"}`); code != http.StatusOK {
		t.Fatalf("create team2 network = %d %v", code, body)
	}
	_, nets := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, "")
	rawNets, _ := json.Marshal(nets)
	if strings.Contains(string(rawNets), "team-b-net") {
		t.Fatalf("bearer leaked other team network: %s", rawNets)
	}
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/switch-team",
		`{"team_id":`+itoa(env.team.ID)+`}`); code != http.StatusOK {
		t.Fatalf("switch back = %d %v", code, body)
	}
	// 账户/团队/审计/中继配置：一律 401（即使私有不返回 404）。
	for _, path := range []string{
		"/v1/auth/me", "/v1/teams", "/v1/users", "/v1/relays/config",
		fmt.Sprintf("/v1/teams/%d/audit", env.team.ID), "/v1/auth/api-tokens",
	} {
		if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+path, plain, ""); code != http.StatusUnauthorized {
			t.Fatalf("bearer %s = %d, want 401", path, code)
		}
	}
	if code, _ := doBearer(t, nil, http.MethodPost, env.srv.URL+"/v1/auth/local/login", plain,
		`{"email_or_username":"admin","password":"password123"}`); code != http.StatusUnauthorized {
		t.Fatalf("bearer login = %d, want 401", code)
	}
	// 公开 healthz 带 Bearer 仍可用。
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/healthz", plain, ""); code != http.StatusOK {
		t.Fatalf("bearer healthz = %d", code)
	}

	// last_used 被记录。
	toks, err := env.st.ListAPITokens(context.Background(), env.user.ID, env.team.ID)
	if err != nil || len(toks) != 1 {
		t.Fatalf("list stored tokens = %+v, %v", toks, err)
	}
	if toks[0].LastUsedAt == nil {
		t.Fatal("last_used_at not touched")
	}

	// 优先级：Bearer 存在时忽略 Cookie，绝不回退。
	bob := mustCreateUser(t, env.st, "bob", "bob@example.com", true)
	mustAddMember(t, env.st, env.team.ID, bob.ID, store.RoleViewer)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	bobTok := createAPIToken(t, bobClient, env.srv.URL, "bob-cli")["plaintext"].(string)
	// 用 admin 的 Cookie + bob 的 Bearer：应按 bob(viewer) 授权 → 403。
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/v1/networks", strings.NewReader(`{"id":"cookie-fallback"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bobTok)
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer+cookie create network = %d, want 403 (bearer precedence)", resp.StatusCode)
	}
	// 无效 Bearer + 有效 Cookie → 401（不回退）。
	if code, _ := doBearer(t, env.client, http.MethodGet, env.srv.URL+"/v1/networks", "ol-api-invalid", ""); code != http.StatusUnauthorized {
		t.Fatalf("invalid bearer with cookie = %d, want 401", code)
	}

	// 成员移除 → Bearer 立即失效。
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", bobTok, ""); code != http.StatusOK {
		t.Fatalf("bob bearer before removal = %d", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodDelete,
		fmt.Sprintf("%s/v1/teams/%d/members/%d", env.srv.URL, env.team.ID, bob.ID), ""); code != http.StatusOK {
		t.Fatalf("remove bob = %d", code)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", bobTok, ""); code != http.StatusUnauthorized {
		t.Fatalf("bob bearer after removal = %d, want 401", code)
	}

	// 账号禁用 → 401。
	mustAddMember(t, env.st, env.team.ID, bob.ID, store.RoleViewer)
	if err := env.st.SetUserDisabled(context.Background(), bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", bobTok, ""); code != http.StatusUnauthorized {
		t.Fatalf("disabled bearer = %d, want 401", code)
	}

	// 过期令牌 → 401。
	expRaw := "ol-api-expired-test"
	expSum := sha256.Sum256([]byte(expRaw))
	past := time.Now().Add(-time.Hour)
	if _, err := env.st.CreateAPITokenCapped(context.Background(), store.APIToken{
		UserID: env.user.ID, TeamID: env.team.ID, Name: "expired",
		ExpiresAt: &past, CreatedAt: time.Now(),
	}, expSum[:], 0); err != nil {
		t.Fatal(err)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", expRaw, ""); code != http.StatusUnauthorized {
		t.Fatalf("expired bearer = %d, want 401", code)
	}
}

// —— TOTP ——

func TestTOTPFlow(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/setup", `{}`)
	if code != http.StatusOK {
		t.Fatalf("totp setup = %d %v", code, body)
	}
	secret, _ := body["secret"].(string)
	codesRaw, _ := body["recovery_codes"].([]any)
	if secret == "" || len(codesRaw) != recoveryCount {
		t.Fatalf("totp setup = %v", body)
	}
	otpauth, _ := body["otpauth_url"].(string)
	if !strings.HasPrefix(otpauth, "otpauth://totp/") || !strings.Contains(otpauth, "secret="+secret) {
		t.Fatalf("otpauth = %q", otpauth)
	}
	recovery := make([]string, 0, len(codesRaw))
	for _, c := range codesRaw {
		recovery = append(recovery, c.(string))
	}
	// /me 此时仍未启用。
	_, me := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if u, _ := me["user"].(map[string]any); u["totp_enabled"] != false {
		t.Fatalf("me before enable = %v", me["user"])
	}
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/enable",
		`{"code":"000000"}`); code != http.StatusBadRequest || body["error"] != "invalid_totp" {
		t.Fatalf("enable wrong code = %d %v", code, body)
	}
	cur, err := totpCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/enable",
		`{"code":`+quote(cur)+`}`); code != http.StatusOK {
		t.Fatalf("enable = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/setup", `{}`); code != http.StatusConflict || body["error"] != "totp_already_enabled" {
		t.Fatalf("setup while enabled = %d %v", code, body)
	}
	_, me = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if u, _ := me["user"].(map[string]any); u["totp_enabled"] != true {
		t.Fatalf("me after enable = %v", me["user"])
	}

	// 登录必须带 TOTP。
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"password123"}`); code != http.StatusUnauthorized || body["error"] != "totp_required" {
		t.Fatalf("login without totp = %d %v", code, body)
	}
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"password123","totp":"111111"}`); code != http.StatusUnauthorized || body["error"] != "invalid_totp" {
		t.Fatalf("login bad totp = %d %v", code, body)
	}
	cur, _ = totpCode(secret, time.Now())
	jar := newJarClient(t)
	loginTOTP := func(extra string) (int, map[string]any) {
		return doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
			`{"email_or_username":"admin","password":"password123"`+extra+`}`)
	}
	code, body = loginTOTP(`,"totp":` + quote(cur))
	if code != http.StatusOK {
		t.Fatalf("login totp = %d %v", code, body)
	}
	if u, _ := body["user"].(map[string]any); u["totp_enabled"] != true {
		t.Fatalf("login user = %v", body["user"])
	}
	// 恢复码单次使用。
	code, body = loginTOTP(`,"recovery_code":` + quote(recovery[0]))
	if code != http.StatusOK {
		t.Fatalf("login recovery = %d %v", code, body)
	}
	code, body = loginTOTP(`,"recovery_code":` + quote(recovery[0]))
	if code != http.StatusUnauthorized || body["error"] != "invalid_recovery_code" {
		t.Fatalf("login reused recovery = %d %v", code, body)
	}

	// 关闭：密码必须正确，且必须提供动态码或恢复码（仅有密码不可关闭）。
	code, body = loginTOTP(`,"recovery_code":` + quote(recovery[1]))
	if code != http.StatusOK {
		t.Fatalf("login recovery#2 = %d %v", code, body)
	}
	if code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/totp/disable",
		`{"password":"password123"}`); code != http.StatusBadRequest || body["error"] != "code_required" {
		t.Fatalf("disable password-only = %d %v, want 400 code_required", code, body)
	}
	if code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/totp/disable",
		`{"password":"wrong-password"}`); code != http.StatusBadRequest || body["error"] != "invalid_password" {
		t.Fatalf("disable wrong password = %d %v", code, body)
	}
	if code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/totp/disable",
		`{"password":"password123","code":"000000"}`); code != http.StatusUnauthorized || body["error"] != "invalid_totp" {
		t.Fatalf("disable bad code = %d %v, want 401 invalid_totp", code, body)
	}
	cur, _ = totpCode(secret, time.Now())
	if code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/totp/disable",
		`{"password":"password123","code":`+quote(cur)+`}`); code != http.StatusOK {
		t.Fatalf("disable = %d %v", code, body)
	}
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"password123"}`); code != http.StatusOK {
		t.Fatalf("login after disable = %d %v", code, body)
	}
}

func TestTOTPDisableWithRecoveryCode(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	_, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/setup", `{}`)
	secret, _ := body["secret"].(string)
	rawCodes, _ := body["recovery_codes"].([]any)
	if secret == "" || len(rawCodes) != recoveryCount {
		t.Fatalf("totp setup = %v", body)
	}
	cur, err := totpCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/enable",
		`{"code":`+quote(cur)+`}`); code != http.StatusOK {
		t.Fatalf("enable = %d %v", code, body)
	}
	recovery := rawCodes[0].(string)

	// 无效恢复码：401，且 TOTP 仍保持启用。
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/disable",
		`{"password":"password123","recovery_code":"not-a-recovery-code"}`); code != http.StatusUnauthorized || body["error"] != "invalid_recovery_code" {
		t.Fatalf("disable bad recovery = %d %v, want 401 invalid_recovery_code", code, body)
	}
	if _, me := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); me["user"].(map[string]any)["totp_enabled"] != true {
		t.Fatalf("totp disabled after failed recovery: %v", me["user"])
	}

	// 有效恢复码可关闭；恢复码被单次消费。
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/totp/disable",
		`{"password":"password123","recovery_code":`+quote(recovery)+`}`); code != http.StatusOK {
		t.Fatalf("disable with recovery = %d %v", code, body)
	}
	sum := sha256.Sum256([]byte(normalizeRecoveryCode(recovery)))
	if err := env.st.ConsumeRecoveryCode(context.Background(), env.user.ID, sum[:], time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("recovery code used for disable must be consumed, err = %v", err)
	}
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"password123"}`); code != http.StatusOK {
		t.Fatalf("login after disable = %d %v", code, body)
	}
}

func TestRecoveryCodesUse32Bytes(t *testing.T) {
	codes, hashes, err := newRecoveryCodes(recoveryCount)
	if err != nil {
		t.Fatal(err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	seen := make(map[string]bool, len(codes))
	for i, c := range codes {
		if seen[c] {
			t.Fatalf("duplicate recovery code %q", c)
		}
		seen[c] = true
		raw, err := enc.DecodeString(strings.ToUpper(strings.ReplaceAll(c, "-", "")))
		if err != nil {
			t.Fatalf("recovery code %q not base32: %v", c, err)
		}
		if len(raw) != recoveryCodeBytes {
			t.Fatalf("recovery code entropy = %d bytes, want %d", len(raw), recoveryCodeBytes)
		}
		sum := sha256.Sum256([]byte(normalizeRecoveryCode(c)))
		if !bytes.Equal(sum[:], hashes[i]) {
			t.Fatalf("recovery code %d hash mismatch", i)
		}
	}
}

func TestPrivateTOTPReset(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	bob := mustCreateUser(t, env.st, "bob", "bob@example.com", true)
	mustAddMember(t, env.st, env.team.ID, bob.ID, store.RoleOperator)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)

	_, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/auth/totp/setup", `{}`)
	secret := body["secret"].(string)
	cur, _ := totpCode(secret, time.Now())
	if code, body := doJSON(t, bobClient, http.MethodPost, env.srv.URL+"/v1/auth/totp/enable",
		`{"code":`+quote(cur)+`}`); code != http.StatusOK {
		t.Fatalf("bob enable = %d %v", code, body)
	}
	bobToken := createAPIToken(t, bobClient, env.srv.URL, "bob-cli")["plaintext"].(string)

	// owner 重置其 TOTP：清 secret/恢复码，撤销会话 + API Token。
	if code, body := doJSON(t, env.client, http.MethodPut,
		fmt.Sprintf("%s/v1/users/%d/totp", env.srv.URL, bob.ID), `{}`); code != http.StatusOK {
		t.Fatalf("owner reset totp = %d %v", code, body)
	}
	if code, _ := doJSON(t, bobClient, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("bob session after reset = %d, want 401", code)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", bobToken, ""); code != http.StatusUnauthorized {
		t.Fatalf("bob token after reset = %d, want 401", code)
	}
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"bob","password":"password123"}`); code != http.StatusOK {
		t.Fatalf("bob login after reset = %d %v", code, body)
	}
	// saas 下该端点 404。
	saas := newAuthedEnv(t, ModeSaaS)
	if code, _ := doJSON(t, saas.client, http.MethodPut,
		fmt.Sprintf("%s/v1/users/%d/totp", saas.srv.URL, saas.user.ID), `{}`); code != http.StatusNotFound {
		t.Fatalf("saas totp reset = %d, want 404", code)
	}
}

// —— 密码找回 ——

func TestPasswordResetFlow(t *testing.T) {
	st, _, _ := seedOwnerStore(t)
	mail := &mailCapture{}
	srv := newTestServer(t, st, AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      mail.send,
	})
	adminClient, _ := loginAs(t, srv, "admin", testPassword)
	// 重置前创建的 API Token 与其它会话都必须失效。
	bearer := createAPIToken(t, adminClient, srv.URL, "before-reset")["plaintext"].(string)
	otherSession, _ := loginAs(t, srv, "admin@example.com", testPassword)

	if code, body := doJSON(t, http.DefaultClient, http.MethodGet, srv.URL+"/v1/auth/methods", ""); code != http.StatusOK || body["reset_enabled"] != true {
		t.Fatalf("methods reset_enabled = %d %v", code, body)
	}
	// 未知邮箱：恒 202 且不发信。
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/password/forgot",
		`{"email":"ghost@example.com"}`); code != http.StatusAccepted {
		t.Fatalf("forgot unknown = %d", code)
	}
	if mail.count() != 0 {
		t.Fatalf("mail for unknown = %d", mail.count())
	}
	// 已知邮箱：202 + 发信（链接 /reset#token）。发信在独立 goroutine 中完成。
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/password/forgot",
		`{"email":"admin@example.com"}`); code != http.StatusAccepted {
		t.Fatalf("forgot known = %d", code)
	}
	waitFor(t, 2*time.Second, func() bool { return mail.count() == 1 }, "reset email")
	if mail.lastTo() != "admin@example.com" {
		t.Fatalf("reset mail to %q", mail.lastTo())
	}
	token := extractLinkToken(mail.msgs[0].Body, "/reset#")
	if token == "" {
		t.Fatalf("reset token missing: %q", mail.msgs[0].Body)
	}
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/password/reset",
		`{"token":`+quote(token)+`,"new_password":"newpassword123"}`); code != http.StatusOK {
		t.Fatalf("reset = %d %v", code, body)
	}
	// 单次：重放失败。
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/password/reset",
		`{"token":`+quote(token)+`,"new_password":"another123"}`); code != http.StatusBadRequest || body["error"] != "invalid_token" {
		t.Fatalf("reset reuse = %d %v", code, body)
	}
	// 旧密码不可用，新密码可登录。
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"password123"}`); code != http.StatusUnauthorized {
		t.Fatalf("old password login = %d", code)
	}
	if code, body := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"newpassword123"}`); code != http.StatusOK {
		t.Fatalf("new password login = %d %v", code, body)
	}
	// 全部会话与 API Token 被撤销。
	if code, _ := doJSON(t, otherSession, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("other session after reset = %d", code)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, srv.URL+"/v1/networks", bearer, ""); code != http.StatusUnauthorized {
		t.Fatalf("api token after reset = %d", code)
	}

	// private：未开放（恒 202 / 404），不泄露。
	priv := newAuthedEnv(t, ModePrivate)
	if code, body := doJSON(t, http.DefaultClient, http.MethodGet, priv.srv.URL+"/v1/auth/methods", ""); code != http.StatusOK || body["reset_enabled"] != false {
		t.Fatalf("private reset_enabled = %d %v", code, body)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, priv.srv.URL+"/v1/auth/password/forgot",
		`{"email":"admin@example.com"}`); code != http.StatusAccepted {
		t.Fatalf("private forgot = %d", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, priv.srv.URL+"/v1/auth/password/reset",
		`{"token":"x","new_password":"newpassword123"}`); code != http.StatusNotFound {
		t.Fatalf("private reset = %d, want 404", code)
	}
}

// TestResetMailConcurrencyBounded 证明非协作的注入 SendMail 即使挂起，也不会
// 按请求数产生 goroutine：同一 authState 最多占用 maxConcurrentMailSends 个发送槽。
func TestResetMailConcurrencyBounded(t *testing.T) {
	started := make(chan struct{}, 32)
	release := make(chan struct{})
	send := func(_ context.Context, _, _, _ string) error {
		started <- struct{}{}
		<-release
		return nil
	}
	a := &authState{
		sendMail:      send,
		mailSlots:     make(chan struct{}, maxConcurrentMailSends),
		log:           discardLogger(),
		publicBaseURL: "https://console.example.com",
	}
	for i := 0; i < 32; i++ {
		a.dispatchPasswordResetEmail(store.User{ID: 1, Email: "u@example.com"}, "raw-token")
	}
	for i := 0; i < maxConcurrentMailSends; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatalf("only %d/%d mail sends started", i, maxConcurrentMailSends)
		}
	}
	select {
	case <-started:
		t.Fatalf("mail sends exceeded bound %d", maxConcurrentMailSends)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
}

// TestForgotPasswordDoesNotWaitForMail 证明 202 不等待 SMTP：发信被阻塞时
// 请求仍立即返回，未知/已知邮箱无法通过耗时区分。
func TestForgotPasswordDoesNotWaitForMail(t *testing.T) {
	st, _, _ := seedOwnerStore(t)
	started := make(chan string, 1)
	release := make(chan struct{})
	finished := make(chan struct{})
	var once, finishOnce sync.Once
	finish := func() { finishOnce.Do(func() { close(finished) }) }
	send := func(ctx context.Context, to, subject, body string) error {
		once.Do(func() { started <- body })
		select {
		case <-release:
			finish()
			return nil
		case <-ctx.Done():
			finish()
			return ctx.Err()
		}
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	srv := newTestServer(t, st, AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      send,
	})

	done := make(chan error, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/auth/password/forgot",
			strings.NewReader(`{"email":"admin@example.com"}`))
		if err != nil {
			done <- err
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- err
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			done <- fmt.Errorf("forgot status = %d, want 202", resp.StatusCode)
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("forgot blocked on synchronous mail delivery")
	}

	var body string
	select {
	case body = <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("mail delivery did not start")
	}
	// 令牌同步创建并已包含在邮件中。
	if extractLinkToken(body, "/reset#") == "" {
		t.Fatalf("reset token missing from mail: %q", body)
	}
	close(release)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("mail goroutine did not finish")
	}
}

// —— 审计 ——

func TestTeamAuditScopingAndPagination(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	// 产生团队维度事件。
	if code, body := doJSON(t, env.client, http.MethodPut,
		fmt.Sprintf("%s/v1/teams/%d", env.srv.URL, env.team.ID), `{"name":"Renamed"}`); code != http.StatusOK {
		t.Fatalf("rename team = %d %v", code, body)
	}
	invBody := createAPIToken(t, env.client, env.srv.URL, "tok")
	_ = invBody
	code, inviteCreate := createInviteAPI(t, env.client, env.srv.URL, env.team.ID, `{"role":"viewer"}`)
	if code != http.StatusOK {
		t.Fatalf("create invite = %d %v", code, inviteCreate)
	}
	invitePlain := inviteToken(t, inviteCreate)
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks",
		`{"id":"aud-net","name":"AuditNet"}`); code != http.StatusOK {
		t.Fatalf("create network = %d %v", code, body)
	}

	code, body := doJSON(t, env.client, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit?limit=100", env.srv.URL, env.team.ID), "")
	if code != http.StatusOK {
		t.Fatalf("audit = %d %v", code, body)
	}
	events := auditEvents(t, body)
	if len(events) < 4 {
		t.Fatalf("audit events = %d, want >=4", len(events))
	}
	for i := 1; i < len(events); i++ {
		if events[i-1]["id"].(float64) <= events[i]["id"].(float64) {
			t.Fatalf("audit not newest-first: %v", events)
		}
	}
	for _, action := range []string{"team.update", "invite.create", "api_token.create", "network.create"} {
		if !hasAction(events, action) {
			t.Fatalf("missing audit action %s in %v", action, events)
		}
	}
	if events[0]["actor"] != "admin" {
		t.Fatalf("audit actor = %v", events[0]["actor"])
	}
	if roles, _ := events[0]["roles"].([]any); len(roles) == 0 || roles[0] != "owner" {
		t.Fatalf("audit roles = %v", events[0]["roles"])
	}
	// 明文令牌不得落审计。
	rawJSON, _ := json.Marshal(events)
	if strings.Contains(string(rawJSON), invitePlain) || strings.Contains(string(rawJSON), invBody["plaintext"].(string)) {
		t.Fatalf("audit leaked plaintext token: %s", rawJSON)
	}

	// 分页：limit + before_id。
	code, body = doJSON(t, env.client, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit?limit=2", env.srv.URL, env.team.ID), "")
	if code != http.StatusOK {
		t.Fatalf("audit page1 = %d", code)
	}
	page1 := auditEvents(t, body)
	if len(page1) != 2 {
		t.Fatalf("page1 len = %d", len(page1))
	}
	code, body = doJSON(t, env.client, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit?limit=2&before_id=%d", env.srv.URL, env.team.ID, uint64(page1[1]["id"].(float64))), "")
	if code != http.StatusOK {
		t.Fatalf("audit page2 = %d", code)
	}
	page2 := auditEvents(t, body)
	if len(page2) == 0 || page2[0]["id"].(float64) >= page1[1]["id"].(float64) {
		t.Fatalf("audit page2 = %v", page2)
	}
	if code, _ := doJSON(t, env.client, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit?limit=abc", env.srv.URL, env.team.ID), ""); code != http.StatusBadRequest {
		t.Fatalf("audit bad limit = %d", code)
	}

	// 权限：admin 可读；operator/viewer 403；非成员 404；Bearer 401。
	admin := mustCreateUser(t, env.st, "aud-admin", "aud-admin@example.com", true)
	mustAddMember(t, env.st, env.team.ID, admin.ID, store.RoleAdmin)
	adminClient, _ := loginAs(t, env.srv, "aud-admin", testPassword)
	if code, _ := doJSON(t, adminClient, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit", env.srv.URL, env.team.ID), ""); code != http.StatusOK {
		t.Fatalf("admin audit = %d, want 200", code)
	}
	op := mustCreateUser(t, env.st, "aud-op", "aud-op@example.com", true)
	mustAddMember(t, env.st, env.team.ID, op.ID, store.RoleOperator)
	opClient, _ := loginAs(t, env.srv, "aud-op", testPassword)
	if code, _ := doJSON(t, opClient, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit", env.srv.URL, env.team.ID), ""); code != http.StatusForbidden {
		t.Fatalf("operator audit = %d, want 403", code)
	}
	outsider := mustCreateUser(t, env.st, "aud-out", "aud-out@example.com", true)
	mustCreatePersonalTeam(t, env.st, outsider.ID, "aud-out-personal")
	outClient, _ := loginAs(t, env.srv, "aud-out", testPassword)
	if code, _ := doJSON(t, outClient, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit", env.srv.URL, env.team.ID), ""); code != http.StatusNotFound {
		t.Fatalf("non-member audit = %d, want 404", code)
	}
	bearer := createAPIToken(t, env.client, env.srv.URL, "aud-bearer")["plaintext"].(string)
	if code, _ := doBearer(t, nil, http.MethodGet,
		fmt.Sprintf("%s/v1/teams/%d/audit", env.srv.URL, env.team.ID), bearer, ""); code != http.StatusUnauthorized {
		t.Fatalf("bearer audit = %d, want 401", code)
	}
}

// —— API Token 与密码重置的联动 ——

func TestPasswordChangeRevokesAPITokens(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	plain := createAPIToken(t, env.client, env.srv.URL, "change-pw")["plaintext"].(string)
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, ""); code != http.StatusOK {
		t.Fatalf("bearer before change = %d", code)
	}
	code, body := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/auth/password",
		`{"old_password":"password123","new_password":"newpassword123"}`)
	if code != http.StatusOK {
		t.Fatalf("change password = %d %v", code, body)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, ""); code != http.StatusUnauthorized {
		t.Fatalf("bearer after change = %d, want 401", code)
	}
	// 当前会话仍有效（换发）。
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("current session after change = %d", code)
	}
}

func TestPrivateUserResetAndDisableRevokeAPITokens(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	bob := mustCreateUser(t, env.st, "bob", "bob@example.com", true)
	mustAddMember(t, env.st, env.team.ID, bob.ID, store.RoleOperator)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	plain := createAPIToken(t, bobClient, env.srv.URL, "bob-cli")["plaintext"].(string)
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, ""); code != http.StatusOK {
		t.Fatalf("bob bearer before reset = %d", code)
	}
	if code, body := doJSON(t, env.client, http.MethodPut,
		fmt.Sprintf("%s/v1/users/%d/password", env.srv.URL, bob.ID), `{"password":"resetpass123"}`); code != http.StatusOK {
		t.Fatalf("admin reset password = %d %v", code, body)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain, ""); code != http.StatusUnauthorized {
		t.Fatalf("bearer after admin reset = %d, want 401", code)
	}

	// 重新建一个 token 后禁用账号 → 401。
	bobClient2, _ := loginAs(t, env.srv, "bob", "resetpass123")
	// 管理员重置后 must_change_password=true，须先自助改密。
	if code, body := doJSON(t, bobClient2, http.MethodPut, env.srv.URL+"/v1/auth/password",
		`{"old_password":"resetpass123","new_password":"bobnewpass123"}`); code != http.StatusOK {
		t.Fatalf("bob change password = %d %v", code, body)
	}
	plain2 := createAPIToken(t, bobClient2, env.srv.URL, "bob-cli-2")["plaintext"].(string)
	if code, body := doJSON(t, env.client, http.MethodPut,
		fmt.Sprintf("%s/v1/users/%d/disabled", env.srv.URL, bob.ID), `{"disabled":true}`); code != http.StatusOK {
		t.Fatalf("disable bob = %d %v", code, body)
	}
	if code, _ := doBearer(t, nil, http.MethodGet, env.srv.URL+"/v1/networks", plain2, ""); code != http.StatusUnauthorized {
		t.Fatalf("bearer after disable = %d, want 401", code)
	}
}
