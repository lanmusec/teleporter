package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

// —— T4-A1 平台测试辅助 ——

// testPlatformStepUpSecret 是测试用 HMAC 共享密钥（32 字节 hex）。
const testPlatformStepUpSecret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// newPlatformEnv 返回 saas 已登录 owner + 平台管理员授权（默认未启用 TOTP）。
// step-up 使用固定共享密钥，便于测试 Cookie 绑定/跨实例校验。
func newPlatformEnv(t *testing.T) *authedEnv {
	t.Helper()
	env := newAuthedEnvWithAuth(t, AuthConfig{Mode: ModeSaaS, PlatformStepUpSecret: testPlatformStepUpSecret})
	if err := env.st.AddPlatformAdmin(context.Background(), env.user.ID, 0); err != nil {
		t.Fatalf("grant platform admin: %v", err)
	}
	return env
}

// enableTestTOTP 直接在 store 启用 TOTP 并写入恢复码（避免测试依赖 setup 流程）。
func enableTestTOTP(t *testing.T, st store.Store, uid uint64, codes int) (string, []string) {
	t.Helper()
	secret, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	raw, hashes, err := newRecoveryCodes(codes)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserTOTP(context.Background(), uid, true, secret); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserRecoveryCodes(context.Background(), uid, hashes); err != nil {
		t.Fatal(err)
	}
	return secret, raw
}

func totpNow(t *testing.T, secret string) string {
	t.Helper()
	code, err := totpCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func stepUp(t *testing.T, env *authedEnv, body string) (int, map[string]any) {
	t.Helper()
	return doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/platform/step-up", body)
}

// loginWithTOTP 在启用 TOTP 后重新登录（登录本身要求第二因子）。
func loginWithTOTP(t *testing.T, srv *httptest.Server, login, password, secret string) *http.Client {
	t.Helper()
	jar := newJarClient(t)
	body := `{"email_or_username":` + quote(login) + `,"password":` + quote(password) +
		`,"totp":` + quote(totpNow(t, secret)) + `}`
	code, resp := doJSON(t, jar, http.MethodPost, srv.URL+"/v1/auth/local/login", body)
	if code != http.StatusOK {
		t.Fatalf("login with totp %s = %d %v", login, code, resp)
	}
	return jar
}

// platformReady 启用 TOTP 并完成 step-up，返回 secret。
func platformReady(t *testing.T, env *authedEnv) string {
	t.Helper()
	secret, _ := enableTestTOTP(t, env.st, env.user.ID, 1)
	if code, body := stepUp(t, env, `{"totp":`+quote(totpNow(t, secret))+`}`); code != http.StatusOK {
		t.Fatalf("platform step-up = %d %v", code, body)
	}
	return secret
}

func errCode(body map[string]any) string {
	s, _ := body["error"].(string)
	return s
}

func TestPlatformPrivate404(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/overview", "")
	if code != http.StatusNotFound || errCode(body) != "not_found" {
		t.Fatalf("private platform (auth) = %d %v, want 404", code, body)
	}
	// 未认证请求同样 404（不泄露端点存在性）。
	anon := newJarClient(t)
	code, _ = doJSON(t, anon, http.MethodGet, env.srv.URL+"/v1/platform/overview", "")
	if code != http.StatusNotFound {
		t.Fatalf("private platform (anon) = %d, want 404", code)
	}
}

func TestPlatformBearerUnauthorized(t *testing.T) {
	env := newPlatformEnv(t)
	// 即使 Bearer token 有效，平台 API 也只接受 Cookie 会话。
	raw := "ol-api-valid-token"
	sum := sha256.Sum256([]byte(raw))
	if _, err := env.st.CreateAPITokenCapped(context.Background(), store.APIToken{
		UserID: env.user.ID, TeamID: env.team.ID, Name: "bearer",
	}, sum[:], 0); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/v1/platform/overview", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	resp, err := newJarClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("platform bearer = %d, want 401", resp.StatusCode)
	}
}

func TestPlatformTOTPRequiredAndStepUp(t *testing.T) {
	env := newPlatformEnv(t)
	// TOTP 未启用：所有平台端点（含 step-up）→ 403 platform_mfa_required。
	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/overview", "")
	if code != http.StatusForbidden || errCode(body) != "platform_mfa_required" {
		t.Fatalf("overview without totp = %d %v", code, body)
	}
	if code, body := stepUp(t, env, `{"totp":"123456"}`); code != http.StatusForbidden || errCode(body) != "platform_mfa_required" {
		t.Fatalf("step-up without totp = %d %v", code, body)
	}

	secret, recovery := enableTestTOTP(t, env.st, env.user.ID, 2)
	// /me 暴露 platform_admin 与 totp_enabled。
	_, me := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	u, _ := me["user"].(map[string]any)
	if u["platform_admin"] != true || u["totp_enabled"] != true {
		t.Fatalf("me user = %v", me["user"])
	}
	// 已启用 TOTP 但未 step-up。
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/overview", "")
	if code != http.StatusForbidden || errCode(body) != "step_up_required" {
		t.Fatalf("overview before step-up = %d %v", code, body)
	}
	if code, body := stepUp(t, env, `{"totp":"000000"}`); code != http.StatusUnauthorized || errCode(body) != "invalid_totp" {
		t.Fatalf("bad totp step-up = %d %v", code, body)
	}
	if code, body := stepUp(t, env, `{"totp":`+quote(totpNow(t, secret))+`}`); code != http.StatusOK {
		t.Fatalf("step-up = %d %v", code, body)
	}

	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/overview", "")
	if code != http.StatusOK {
		t.Fatalf("overview after step-up = %d %v", code, body)
	}
	if body["users"].(float64) != 1 || body["teams"].(float64) != 1 || body["platform_admins"].(float64) != 1 {
		t.Fatalf("overview = %v", body)
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/users?query=admin", "")
	if code != http.StatusOK || body["total"].(float64) != 1 {
		t.Fatalf("user list = %d %v", code, body)
	}
	if users, _ := body["users"].([]any); len(users) != 1 || users[0].(map[string]any)["platform_admin"] != true {
		t.Fatalf("user list users = %v", body["users"])
	}

	// 新会话（重新登录）没有 step-up，可用恢复码完成一次。
	clearSessionCookieForTest(t, env)
	env.client = loginWithTOTP(t, env.srv, "admin", testPassword, secret)
	if code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/overview", ""); code != http.StatusForbidden || errCode(body) != "step_up_required" {
		t.Fatalf("new session overview = %d %v", code, body)
	}
	if code, body := stepUp(t, env, `{"recovery_code":`+quote(recovery[0])+`}`); code != http.StatusOK {
		t.Fatalf("recovery step-up = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/overview", ""); code != http.StatusOK {
		t.Fatalf("overview after recovery step-up = %d", code)
	}
	// 恢复码单次使用：再次登录后同一恢复码失败。
	clearSessionCookieForTest(t, env)
	env.client = loginWithTOTP(t, env.srv, "admin", testPassword, secret)
	if code, body := stepUp(t, env, `{"recovery_code":`+quote(recovery[0])+`}`); code != http.StatusUnauthorized || errCode(body) != "invalid_totp" {
		t.Fatalf("reused recovery code = %d %v", code, body)
	}
}

// clearSessionCookieForTest 通过登出清掉客户端 Cookie（模拟重新登录）。
func clearSessionCookieForTest(t *testing.T, env *authedEnv) {
	t.Helper()
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/logout", ""); code != http.StatusOK {
		t.Fatalf("logout = %d %v", code, body)
	}
}

func TestPlatformAdminsProtection(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	st := env.st
	ctx := context.Background()
	second := mustCreateUser(t, st, "second-admin", "second@example.com", true)
	disabled := mustCreateUser(t, st, "disabled-user", "disabled@example.com", true)
	if err := st.SetUserDisabled(ctx, disabled.ID, true); err != nil {
		t.Fatal(err)
	}

	selfURL := env.srv.URL + "/v1/platform/admins/" + itoa(env.user.ID)
	if code, body := doJSON(t, env.client, http.MethodDelete, selfURL, ""); code != http.StatusConflict || errCode(body) != "last_platform_admin" {
		t.Fatalf("revoke last admin = %d %v", code, body)
	}
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/platform/admins",
		`{"username":"second-admin"}`)
	if code != http.StatusOK {
		t.Fatalf("grant second admin = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/platform/admins",
		`{"user_id":`+itoa(disabled.ID)+`}`); code != http.StatusBadRequest || errCode(body) != "user_disabled" {
		t.Fatalf("grant disabled admin = %d %v", code, body)
	}
	// 平台管理员不可被禁用（即使是另一个平台管理员）。
	if code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/users/"+itoa(second.ID)+"/disabled", `{"disabled":true}`); code != http.StatusForbidden || errCode(body) != "platform_admin_protected" {
		t.Fatalf("disable platform admin = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/users/"+itoa(env.user.ID)+"/disabled", `{"disabled":true}`); code != http.StatusForbidden || errCode(body) != "self_protected" {
		t.Fatalf("self disable = %d %v", code, body)
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/admins", "")
	if code != http.StatusOK {
		t.Fatalf("list admins = %d %v", code, body)
	}
	if admins, _ := body["admins"].([]any); len(admins) != 2 {
		t.Fatalf("admins = %v", body["admins"])
	}
	if code, body := doJSON(t, env.client, http.MethodDelete,
		env.srv.URL+"/v1/platform/admins/"+itoa(second.ID), ""); code != http.StatusOK {
		t.Fatalf("revoke second admin = %d %v", code, body)
	}
	if admins, _ := st.ListPlatformAdmins(ctx); len(admins) != 1 || admins[0].UserID != env.user.ID {
		t.Fatalf("admins after revoke = %+v", admins)
	}
}

func TestPlatformUserDisable(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	st := env.st
	ctx := context.Background()

	// 非 owner 成员：带会话、API Token、邀请与其创建的 enroll token。
	target := mustCreateUser(t, st, "target-user", "target@example.com", true)
	if err := st.AddTeamMember(ctx, env.team.ID, target.ID, store.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "plat-net", Name: "Plat Net", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	net, err := st.GetNetworkByTeamAndID(ctx, env.team.ID, "plat-net")
	if err != nil {
		t.Fatal(err)
	}
	sumEnroll := sha256.Sum256([]byte("target-enroll"))
	if err := st.CreateToken(ctx, store.Token{
		ID: "target-enroll", NetworkUID: net.UID, CreatedBy: target.ID,
		ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, sumEnroll[:]); err != nil {
		t.Fatal(err)
	}
	sumAPI := sha256.Sum256([]byte("target-api"))
	if _, err := st.CreateAPITokenCapped(ctx, store.APIToken{
		UserID: target.ID, TeamID: env.team.ID, Name: "target",
	}, sumAPI[:], 0); err != nil {
		t.Fatal(err)
	}
	sumInvite := sha256.Sum256([]byte("target-invite"))
	if _, err := st.CreateTeamInvite(ctx, store.TeamInvite{
		TeamID: env.team.ID, Role: store.RoleViewer, UsesLeft: 1,
		ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(), CreatedBy: target.ID,
	}, sumInvite[:]); err != nil {
		t.Fatal(err)
	}
	targetClient, _ := loginAs(t, env.srv, "target-user", testPassword)

	code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/users/"+itoa(target.ID)+"/disabled",
		`{"disabled":true,"reason":"abuse"}`)
	if code != http.StatusOK {
		t.Fatalf("disable user = %d %v", code, body)
	}
	if u, _ := st.GetUserByID(ctx, target.ID); !u.Disabled {
		t.Fatal("target not disabled")
	}
	if code, _ := doJSON(t, targetClient, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("target session after disable = %d, want 401", code)
	}
	if toks, _ := st.ListAPITokens(ctx, target.ID, env.team.ID); len(toks) != 0 {
		t.Fatalf("target api tokens = %+v", toks)
	}
	if keys, _ := st.ListTeamInvites(ctx, env.team.ID); len(keys) != 0 {
		t.Fatalf("target invites = %+v", keys)
	}
	if toks, _ := st.ListTokens(ctx); len(toks) != 0 {
		t.Fatalf("target enroll tokens = %+v", toks)
	}
	// 重新启用（凭据不恢复）；会话撤销与找回链接（无邮件通道时恒 202）。
	if code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/users/"+itoa(target.ID)+"/disabled", `{"disabled":false}`); code != http.StatusOK {
		t.Fatalf("enable user = %d %v", code, body)
	}
	targetClient, _ = loginAs(t, env.srv, "target-user", testPassword)
	if code, body := doJSON(t, env.client, http.MethodPost,
		env.srv.URL+"/v1/platform/users/"+itoa(target.ID)+"/sessions/revoke", `{}`); code != http.StatusOK {
		t.Fatalf("revoke sessions = %d %v", code, body)
	}
	if code, _ := doJSON(t, targetClient, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("target session after revoke = %d, want 401", code)
	}
	if code, body := doJSON(t, env.client, http.MethodPost,
		env.srv.URL+"/v1/platform/users/"+itoa(target.ID)+"/password-reset", `{}`); code != http.StatusAccepted || body["status"] != "pending" {
		t.Fatalf("platform password reset = %d %v", code, body)
	}

	// owner：409 owner_teams_require_transfer（平台应改为停用团队）。
	owner := mustCreateUser(t, st, "target-owner", "target-owner@example.com", true)
	if _, err := st.CreateTeamWithOwner(ctx, store.Team{Slug: "owner-team", Name: "Owner Team", Kind: store.TeamOrg}, owner.ID); err != nil {
		t.Fatal(err)
	}
	code, body = doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/users/"+itoa(owner.ID)+"/disabled", `{"disabled":true}`)
	if code != http.StatusConflict || errCode(body) != "owner_teams_require_transfer" {
		t.Fatalf("disable owner = %d %v", code, body)
	}
}

func TestPlatformTeamSuspendResume(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	st := env.st
	ctx := context.Background()

	owner := mustCreateUser(t, st, "team-owner", "team-owner@example.com", true)
	teamID, err := st.CreateTeamWithOwner(ctx, store.Team{Slug: "suspend-me", Name: "Suspend Me", Kind: store.TeamOrg}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	ownerClient, _ := loginAs(t, env.srv, "team-owner", testPassword)
	sumAPI := sha256.Sum256([]byte("team-api"))
	if _, err := st.CreateAPITokenCapped(ctx, store.APIToken{
		UserID: owner.ID, TeamID: teamID, Name: "team",
	}, sumAPI[:], 0); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "enroll-net", TeamID: teamID}); err != nil {
		t.Fatalf("create network: %v", err)
	}
	enrollNet, err := st.GetNetworkByTeamAndID(ctx, teamID, "enroll-net")
	if err != nil {
		t.Fatal(err)
	}
	sumEnroll := sha256.Sum256([]byte("team-enroll"))
	if err := st.CreateToken(ctx, store.Token{
		ID: "team-enroll", NetworkUID: enrollNet.UID, ExpiresAt: time.Now().Add(time.Hour),
		UsesLeft: 3, CreatedAt: time.Now(),
	}, sumEnroll[:]); err != nil {
		t.Fatal(err)
	}
	sumInvite := sha256.Sum256([]byte("team-invite"))
	if _, err := st.CreateTeamInvite(ctx, store.TeamInvite{
		TeamID: teamID, Role: store.RoleViewer, UsesLeft: 1,
		ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(), CreatedBy: owner.ID,
	}, sumInvite[:]); err != nil {
		t.Fatal(err)
	}

	code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/teams/"+itoa(teamID)+"/suspended",
		`{"suspended":true,"reason":"abuse"}`)
	if code != http.StatusOK {
		t.Fatalf("suspend team = %d %v", code, body)
	}
	team, _ := st.GetTeam(ctx, teamID)
	if !team.Suspended() || team.SuspendedReason != "abuse" || team.SuspendedBy != env.user.ID {
		t.Fatalf("team after suspend = %+v", team)
	}
	// 会话/令牌/邀请撤销。
	if code, _ := doJSON(t, ownerClient, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("owner session after suspend = %d, want 401", code)
	}
	if toks, _ := st.ListAPITokens(ctx, owner.ID, teamID); len(toks) != 0 {
		t.Fatalf("team api tokens = %+v", toks)
	}
	if invs, _ := st.ListTeamInvites(ctx, teamID); len(invs) != 0 {
		t.Fatalf("team invites = %+v", invs)
	}
	if toks, _ := st.ListTokens(ctx); len(toks) != 0 {
		t.Fatalf("team enroll tokens after suspend = %+v", toks)
	}
	// 唯一团队被停用：登录返回 team_suspended。
	code, body = doJSON(t, newJarClient(t), http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"team-owner","password":`+quote(testPassword)+`}`)
	if code != http.StatusForbidden || errCode(body) != "team_suspended" {
		t.Fatalf("login suspended team = %d %v", code, body)
	}
	// 平台列表/概览可见停用团队。
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/teams?suspended=true", "")
	if code != http.StatusOK || body["total"].(float64) != 1 {
		t.Fatalf("suspended teams = %d %v", code, body)
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/overview", "")
	if code != http.StatusOK || body["suspended_teams"].(float64) != 1 {
		t.Fatalf("overview suspended = %d %v", code, body)
	}
	// 停用期间新登录会话被拒绝；创建 API Token 也因团队停用而 403（回到恢复后验证）。
	code, body = doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/teams/"+itoa(teamID)+"/suspended", `{"suspended":false}`)
	if code != http.StatusOK {
		t.Fatalf("resume team = %d %v", code, body)
	}
	team, _ = st.GetTeam(ctx, teamID)
	if team.Suspended() || team.SuspendedReason != "" || team.SuspendedBy != 0 {
		t.Fatalf("team after resume = %+v", team)
	}
	ownerClient, _ = loginAs(t, env.srv, "team-owner", testPassword)
	if code, _ := doJSON(t, ownerClient, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("owner login after resume = %d", code)
	}
}

func TestPlatformAuditScoping(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	st := env.st
	ctx := context.Background()
	now := time.Now().UTC()
	for _, ev := range []store.AuditEvent{
		{TeamID: env.team.ID, Actor: "scope-actor", Action: "scope.team", At: now},
		{Actor: "scope-actor", Action: "scope.account", At: now},
		{Scope: "platform", Actor: "scope-actor", Action: "scope.platform", At: now},
	} {
		if err := st.AppendAudit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/audit?scope=platform&actor=scope-actor", "")
	if code != http.StatusOK {
		t.Fatalf("audit platform = %d %v", code, body)
	}
	events, _ := body["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["action"] != "scope.platform" {
		t.Fatalf("platform audit events = %v", body["events"])
	}
	code, body = doJSON(t, env.client, http.MethodGet,
		env.srv.URL+"/v1/platform/audit?scope=team&team_id="+itoa(env.team.ID), "")
	if code != http.StatusOK {
		t.Fatalf("audit team = %d %v", code, body)
	}
	events, _ = body["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["action"] != "scope.team" ||
		events[0].(map[string]any)["scope"] != "team" {
		t.Fatalf("team audit events = %v", body["events"])
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/audit?scope=account", "")
	if code != http.StatusOK {
		t.Fatalf("audit account = %d %v", code, body)
	}
	for _, raw := range body["events"].([]any) {
		if raw.(map[string]any)["scope"] != "account" {
			t.Fatalf("account scope leaked: %v", raw)
		}
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/audit?scope=bogus", ""); code != http.StatusBadRequest {
		t.Fatalf("invalid scope = %d, want 400", code)
	}
}

func TestPlatformRelayConfig(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/relays/config", "")
	if code != http.StatusOK || body["config"] == nil {
		t.Fatalf("get platform relay config = %d %v", code, body)
	}
	code, body = doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/platform/relays/config",
		`{"region":"platform-region","max_reservations":11,"circuit_duration_sec":45,"circuit_data_bytes":1048576}`)
	if code != http.StatusOK {
		t.Fatalf("put platform relay config = %d %v", code, body)
	}
	rc, err := env.st.GetRelayConfig(context.Background())
	if err != nil || rc.Region != "platform-region" || rc.MaxReservations != 11 {
		t.Fatalf("relay config = %+v, %v", rc, err)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/platform/relays/config",
		`{"region":"","max_reservations":0}`); code != http.StatusBadRequest {
		t.Fatalf("invalid relay config = %d, want 400", code)
	}
	// 平台写操作落 platform scope 审计。
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/audit?scope=platform&action=platform.relay_config.update", "")
	if code != http.StatusOK {
		t.Fatalf("relay audit = %d %v", code, body)
	}
	if events, _ := body["events"].([]any); len(events) != 1 {
		t.Fatalf("relay audit events = %v", body["events"])
	}
}

func TestPlatformTeamDetail(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/teams/"+itoa(env.team.ID), "")
	if code != http.StatusOK {
		t.Fatalf("team detail = %d %v", code, body)
	}
	team, _ := body["team"].(map[string]any)
	if team["id"].(float64) != float64(env.team.ID) || team["owner_username"] != env.user.Username {
		t.Fatalf("team detail team = %v", body["team"])
	}
	if members, _ := body["members"].([]any); len(members) != 1 {
		t.Fatalf("team members = %v", body["members"])
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/users/"+itoa(env.user.ID), "")
	if code != http.StatusOK {
		t.Fatalf("user detail = %d %v", code, body)
	}
	if teams, _ := body["teams"].([]any); len(teams) != 1 || teams[0].(map[string]any)["role"] != "owner" {
		t.Fatalf("user detail teams = %v", body["teams"])
	}
	code, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/platform/users/999999", "")
	if code != http.StatusNotFound {
		t.Fatalf("unknown user = %d %v", code, body)
	}
}

// TestPlatformAdminLoginOnlySuspendedTeam 平台管理员的唯一团队被停用后仍可登录：
// 获得 platform-only 会话（active_team=null），可完成 step-up 并访问平台端点。
func TestPlatformAdminLoginOnlySuspendedTeam(t *testing.T) {
	env := newPlatformEnv(t)
	ctx := context.Background()
	if err := env.st.SetTeamSuspended(ctx, env.team.ID, true, "abuse", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	jar := newJarClient(t)
	code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":`+quote(testPassword)+`}`)
	if code != http.StatusOK {
		t.Fatalf("login with only suspended team = %d %v", code, body)
	}
	if body["active_team"] != nil {
		t.Fatalf("platform-only active_team = %v, want null", body["active_team"])
	}
	teams, _ := body["teams"].([]any)
	if len(teams) != 1 {
		t.Fatalf("platform-only teams = %v", body["teams"])
	}
	if tm, _ := teams[0].(map[string]any); tm["id"].(float64) != float64(env.team.ID) || tm["suspended"] != true {
		t.Fatalf("platform-only team view = %v", teams[0])
	}

	code, body = doJSON(t, jar, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK || body["active_team"] != nil {
		t.Fatalf("me (platform-only) = %d %v", code, body)
	}
	code, body = doJSON(t, jar, http.MethodGet, env.srv.URL+"/v1/networks", "")
	if code != http.StatusForbidden || errCode(body) != "no_active_team" {
		t.Fatalf("tenant path (platform-only) = %d %v, want 403 no_active_team", code, body)
	}

	// 启用 TOTP 后 step-up 与平台端点必须可用。
	secret, _ := enableTestTOTP(t, env.st, env.user.ID, 1)
	code, body = doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/platform/step-up",
		`{"totp":`+quote(totpNow(t, secret))+`}`)
	if code != http.StatusOK {
		t.Fatalf("platform-only step-up = %d %v", code, body)
	}
	code, body = doJSON(t, jar, http.MethodGet, env.srv.URL+"/v1/platform/overview", "")
	if code != http.StatusOK {
		t.Fatalf("platform overview (platform-only) = %d %v", code, body)
	}
}

// TestPlatformAdminLoginNoTeam 平台管理员无任何团队仍可登录并切换到后加入的团队。
func TestPlatformAdminLoginNoTeam(t *testing.T) {
	env := newPlatformEnv(t)
	ctx := context.Background()
	u := mustCreateUser(t, env.st, "plat-no-team", "plat-no-team@example.com", true)
	if err := env.st.AddPlatformAdmin(ctx, u.ID, env.user.ID); err != nil {
		t.Fatal(err)
	}
	jar := newJarClient(t)
	code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"plat-no-team","password":`+quote(testPassword)+`}`)
	if code != http.StatusOK || body["active_team"] != nil {
		t.Fatalf("login without team = %d %v", code, body)
	}
	if teams, _ := body["teams"].([]any); len(teams) != 0 {
		t.Fatalf("teams without team = %v", body["teams"])
	}
	if code, _ := doJSON(t, jar, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("me (no team) = %d", code)
	}
	if code, body := doJSON(t, jar, http.MethodGet, env.srv.URL+"/v1/networks", ""); code != http.StatusForbidden || errCode(body) != "no_active_team" {
		t.Fatalf("tenant path (no team) = %d %v", code, body)
	}

	// 成为某团队（非停用）成员后，可从 platform-only 会话切换。
	if err := env.st.AddTeamMember(ctx, env.team.ID, u.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	code, body = doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/auth/switch-team",
		`{"team_id":`+itoa(env.team.ID)+`}`)
	if code != http.StatusOK {
		t.Fatalf("switch-team from platform-only = %d %v", code, body)
	}
	active, _ := body["active_team"].(map[string]any)
	if active["id"].(float64) != float64(env.team.ID) || active["role"] != "admin" {
		t.Fatalf("switch-team active = %v", body["active_team"])
	}
	code, body = doJSON(t, jar, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("me after switch = %d %v", code, body)
	}
	if active, _ := body["active_team"].(map[string]any); active["id"].(float64) != float64(env.team.ID) {
		t.Fatalf("me active after switch = %v", body["active_team"])
	}
	if code, _ := doJSON(t, jar, http.MethodGet, env.srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("tenant path after switch = %d", code)
	}
}

// TestPlatformOnlyRequiresAdmin 非平台管理员无可用团队仍按原语义拒绝登录。
func TestPlatformOnlyRequiresAdmin(t *testing.T) {
	env := newPlatformEnv(t)
	mustCreateUser(t, env.st, "no-team-user", "no-team-user@example.com", true)
	code, body := doJSON(t, newJarClient(t), http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"no-team-user","password":`+quote(testPassword)+`}`)
	if code != http.StatusForbidden || errCode(body) != "no_team" {
		t.Fatalf("non-admin login without team = %d %v, want 403 no_team", code, body)
	}
}

// —— T4-A1 边界：无状态 step-up ——

// cookieRequest 手工构造请求（不经过 CookieJar），返回状态码、JSON 与响应
// Set-Cookie，便于校验 Cookie 属性与篡改场景。
func cookieRequest(t *testing.T, method, rawURL, body string, cookies ...*http.Cookie) (int, map[string]any, []*http.Cookie) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", req.URL.Scheme+"://"+req.URL.Host)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	return resp.StatusCode, m, resp.Cookies()
}

// jarCookieValue 取客户端 Jar 中某 URL 生效的指定 Cookie。
func jarCookieValue(t *testing.T, client *http.Client, rawURL, name string) string {
	t.Helper()
	u := mustParseURL(t, rawURL)
	if client.Jar == nil {
		return ""
	}
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// tamperCookie 篡改签名载荷中的一个字节（翻转 Base64 末位可能解码成相同
// 字节，不能可靠模拟篡改）。
func tamperCookie(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return v + "x"
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(raw) == 0 {
		return v + "x"
	}
	raw[0] ^= 0x01
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}

// TestPlatformStepUpStatelessCookie 端到端：缺 Cookie 拒绝、step-up 下发符合
// 约定的 HttpOnly Cookie、篡改拒绝、登出清除。
func TestPlatformStepUpStatelessCookie(t *testing.T) {
	env := newPlatformEnv(t)
	secret, _ := enableTestTOTP(t, env.st, env.user.ID, 1)
	overviewURL := env.srv.URL + "/v1/platform/overview"

	if code, body := doJSON(t, env.client, http.MethodGet, overviewURL, ""); code != http.StatusForbidden || errCode(body) != "step_up_required" {
		t.Fatalf("overview before step-up = %d %v", code, body)
	}
	sessionTok := jarCookieValue(t, env.client, overviewURL, sessionCookieName)
	if sessionTok == "" {
		t.Fatal("session cookie missing from jar")
	}
	code, body, setCookies := cookieRequest(t, http.MethodPost, env.srv.URL+"/v1/platform/step-up",
		`{"totp":`+quote(totpNow(t, secret))+`}`,
		&http.Cookie{Name: sessionCookieName, Value: sessionTok})
	if code != http.StatusOK {
		t.Fatalf("step-up = %d %v", code, body)
	}
	var stepUpCookie *http.Cookie
	for _, c := range setCookies {
		if c.Name == platformStepUpCookieName {
			stepUpCookie = c
		}
	}
	if stepUpCookie == nil {
		t.Fatalf("step-up did not set %s: %v", platformStepUpCookieName, setCookies)
	}
	if stepUpCookie.Path != platformStepUpCookiePath || !stepUpCookie.HttpOnly ||
		stepUpCookie.SameSite != http.SameSiteLaxMode || stepUpCookie.Secure ||
		stepUpCookie.MaxAge != int(platformStepUpWindow/time.Second) {
		t.Fatalf("step-up cookie attributes = %+v", stepUpCookie)
	}

	// 缺失 Cookie → 403。
	if code, body, _ := cookieRequest(t, http.MethodGet, overviewURL, "",
		&http.Cookie{Name: sessionCookieName, Value: sessionTok}); code != http.StatusForbidden || errCode(body) != "step_up_required" {
		t.Fatalf("missing step-up cookie = %d %v", code, body)
	}
	// 有效 Cookie → 200。
	if code, body, _ := cookieRequest(t, http.MethodGet, overviewURL, "",
		&http.Cookie{Name: sessionCookieName, Value: sessionTok}, stepUpCookie); code != http.StatusOK {
		t.Fatalf("valid step-up cookie = %d %v", code, body)
	}
	// 篡改 → 403（不泄露原因）。
	tampered := &http.Cookie{Name: platformStepUpCookieName, Value: tamperCookie(stepUpCookie.Value)}
	if code, body, _ := cookieRequest(t, http.MethodGet, overviewURL, "",
		&http.Cookie{Name: sessionCookieName, Value: sessionTok}, tampered); code != http.StatusForbidden || errCode(body) != "step_up_required" {
		t.Fatalf("tampered step-up cookie = %d %v", code, body)
	}

	// 登出清除 step-up Cookie（Path=/v1/platform）。
	jar := loginWithTOTP(t, env.srv, "admin", testPassword, secret)
	if code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/platform/step-up",
		`{"totp":`+quote(totpNow(t, secret))+`}`); code != http.StatusOK {
		t.Fatalf("jar step-up = %d %v", code, body)
	}
	if jarCookieValue(t, jar, overviewURL, platformStepUpCookieName) == "" {
		t.Fatal("jar missing step-up cookie after step-up")
	}
	if code, body := doJSON(t, jar, http.MethodPost, env.srv.URL+"/v1/logout", ""); code != http.StatusOK {
		t.Fatalf("logout = %d %v", code, body)
	}
	if got := jarCookieValue(t, jar, overviewURL, platformStepUpCookieName); got != "" {
		t.Fatalf("step-up cookie still present after logout: %q", got)
	}
}

// TestPlatformStepUpCookieValidation 直接校验签名载荷：有效/缺失/篡改/过期/
// 错误用户/错误会话，以及两个 authState 共享密钥跨实例互认（同一会话 token）。
func TestPlatformStepUpCookieValidation(t *testing.T) {
	st := store.NewMem()
	a, err := newAuthState(AuthConfig{Mode: ModeSaaS, PlatformStepUpSecret: testPlatformStepUpSecret}, st, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	uid, err := st.CreateUser(context.Background(), store.User{Username: "stepup-user"})
	if err != nil {
		t.Fatal(err)
	}
	const tok = "same-session-token"
	now := time.Now()

	check := func(value string, user uint64, session string, at time.Time) bool {
		r := reqWithCookie(tok)
		if value != "" {
			r.AddCookie(&http.Cookie{Name: platformStepUpCookieName, Value: value})
		}
		return a.verifyPlatformStepUp(r, user, session, at)
	}

	valid := a.signPlatformStepUp(uid, tok, now.Add(time.Minute))
	if !check(valid, uid, tok, now) {
		t.Fatal("valid step-up cookie rejected")
	}
	if check("", uid, tok, now) {
		t.Fatal("missing step-up cookie accepted")
	}
	if check(tamperCookie(valid), uid, tok, now) {
		t.Fatal("tampered step-up cookie accepted")
	}
	expired := a.signPlatformStepUp(uid, tok, now.Add(-time.Second))
	if check(expired, uid, tok, now) {
		t.Fatal("expired step-up cookie accepted")
	}
	wrongUser := a.signPlatformStepUp(uid+1, tok, now.Add(time.Minute))
	if check(wrongUser, uid, tok, now) {
		t.Fatal("wrong-user step-up cookie accepted")
	}
	wrongSession := a.signPlatformStepUp(uid, tok+"-other", now.Add(time.Minute))
	if check(wrongSession, uid, tok, now) {
		t.Fatal("wrong-session step-up cookie accepted")
	}

	// HA：另一实例使用相同密钥即接受（会话 token 相同；会话存储 HA 另见 T4-C1）。
	b, err := newAuthState(AuthConfig{Mode: ModeSaaS, PlatformStepUpSecret: testPlatformStepUpSecret}, st, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	r := reqWithCookie(tok)
	r.AddCookie(&http.Cookie{Name: platformStepUpCookieName, Value: valid})
	if !b.verifyPlatformStepUp(r, uid, tok, now) {
		t.Fatal("shared-secret instance rejected step-up cookie")
	}
	// 不同密钥拒绝。
	c, err := newAuthState(AuthConfig{
		Mode:                 ModeSaaS,
		PlatformStepUpSecret: "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
	}, st, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if c.verifyPlatformStepUp(r, uid, tok, now) {
		t.Fatal("different-secret instance accepted step-up cookie")
	}
}

// TestPlatformTeamTransferOwnerThenDisable 平台可先移交 owner 再禁用原 owner；
// 非成员/已禁用目标被拒绝；操作落平台审计。
func TestPlatformTeamTransferOwnerThenDisable(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	st := env.st
	ctx := context.Background()

	owner := mustCreateUser(t, st, "transfer-owner", "transfer-owner@example.com", true)
	teamID, err := st.CreateTeamWithOwner(ctx, store.Team{Slug: "transfer-team", Name: "Transfer Team", Kind: store.TeamOrg}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	member := mustCreateUser(t, st, "transfer-member", "transfer-member@example.com", true)
	if err := st.AddTeamMember(ctx, teamID, member.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	disabled := mustCreateUser(t, st, "transfer-disabled", "transfer-disabled@example.com", true)
	if err := st.AddTeamMember(ctx, teamID, disabled.ID, store.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserDisabled(ctx, disabled.ID, true); err != nil {
		t.Fatal(err)
	}

	// 禁用 owner 的提示包含其所属团队 ID。
	code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/users/"+itoa(owner.ID)+"/disabled", `{"disabled":true}`)
	if code != http.StatusConflict || errCode(body) != "owner_teams_require_transfer" {
		t.Fatalf("disable owner = %d %v", code, body)
	}
	ids, _ := body["owned_team_ids"].([]any)
	if len(ids) != 1 || ids[0].(float64) != float64(teamID) {
		t.Fatalf("owned_team_ids = %v", body["owned_team_ids"])
	}

	transferURL := env.srv.URL + "/v1/platform/teams/" + itoa(teamID) + "/transfer-owner"
	// 非成员目标 → 404。
	if code, body := doJSON(t, env.client, http.MethodPost, transferURL, `{"user_id":`+itoa(env.user.ID)+`}`); code != http.StatusNotFound || errCode(body) != "member not found" {
		t.Fatalf("transfer to non-member = %d %v", code, body)
	}
	// 已禁用目标 → 400。
	if code, body := doJSON(t, env.client, http.MethodPost, transferURL, `{"user_id":`+itoa(disabled.ID)+`}`); code != http.StatusBadRequest || errCode(body) != "user_disabled" {
		t.Fatalf("transfer to disabled member = %d %v", code, body)
	}
	// 移交给有效成员，返回更新后的团队详情。
	code, body = doJSON(t, env.client, http.MethodPost, transferURL, `{"user_id":`+itoa(member.ID)+`}`)
	if code != http.StatusOK {
		t.Fatalf("transfer owner = %d %v", code, body)
	}
	team, _ := body["team"].(map[string]any)
	if team["owner_username"] != "transfer-member" {
		t.Fatalf("team after transfer = %v", body["team"])
	}
	if m, err := st.GetTeamMember(ctx, teamID, member.ID); err != nil || m.Role != store.RoleOwner {
		t.Fatalf("new owner membership = %+v, %v", m, err)
	}
	if m, err := st.GetTeamMember(ctx, teamID, owner.ID); err != nil || m.Role != store.RoleAdmin {
		t.Fatalf("old owner membership = %+v, %v", m, err)
	}
	// 原 owner 已降级，平台可禁用。
	if code, body := doJSON(t, env.client, http.MethodPut,
		env.srv.URL+"/v1/platform/users/"+itoa(owner.ID)+"/disabled", `{"disabled":true}`); code != http.StatusOK {
		t.Fatalf("disable old owner = %d %v", code, body)
	}
	if u, _ := st.GetUserByID(ctx, owner.ID); !u.Disabled {
		t.Fatal("old owner not disabled")
	}

	code, body = doJSON(t, env.client, http.MethodGet,
		env.srv.URL+"/v1/platform/audit?scope=platform&action=platform.team.transfer_owner", "")
	if code != http.StatusOK {
		t.Fatalf("transfer audit = %d %v", code, body)
	}
	if events, _ := body["events"].([]any); len(events) != 1 {
		t.Fatalf("transfer audit events = %v", body["events"])
	}
}

// TestPlatformTeamRevokeNodes 显式硬处置：节点/known_peers/路由/令牌清除，
// 返回节点数并落平台审计。
func TestPlatformTeamRevokeNodes(t *testing.T) {
	env := newPlatformEnv(t)
	platformReady(t, env)
	st := env.st
	ctx := context.Background()

	if err := st.CreateNetwork(ctx, store.Network{ID: "revoke-net", TeamID: env.team.ID}); err != nil {
		t.Fatal(err)
	}
	net, err := st.GetNetworkByTeamAndID(ctx, env.team.ID, "revoke-net")
	if err != nil {
		t.Fatal(err)
	}
	node := store.Node{
		PeerID: "revoke-peer", NetworkUID: net.UID, LastSeen: time.Now(),
		Vnets: []store.Vnet{{RealSubnet: "192.168.9.0/24", Cidr: "10.240.9.0/24", GatewayVIP: "10.240.9.1"}},
	}
	if _, err := st.PutNode(ctx, node); err != nil {
		t.Fatal(err)
	}
	if err := st.PutKnownPeer(ctx, store.KnownPeer{PeerID: node.PeerID, NetworkUID: net.UID}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("revoke-enroll"))
	if err := st.CreateToken(ctx, store.Token{
		ID: "revoke-enroll", NetworkUID: net.UID, ExpiresAt: time.Now().Add(time.Hour),
		UsesLeft: 1, CreatedAt: time.Now(),
	}, sum[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutNodeConfig(ctx, node.PeerID, net.UID, store.NodeConfigOverride{}); err != nil {
		t.Fatal(err)
	}

	code, body := doJSON(t, env.client, http.MethodPost,
		env.srv.URL+"/v1/platform/teams/"+itoa(env.team.ID)+"/revoke-nodes", "")
	if code != http.StatusOK || body["revoked"].(float64) != 1 {
		t.Fatalf("revoke nodes = %d %v", code, body)
	}
	if nodes, _ := st.ListNodes(ctx); len(nodes) != 0 {
		t.Fatalf("nodes after revoke = %+v", nodes)
	}
	if known, _ := st.ListKnownPeers(ctx); len(known) != 0 {
		t.Fatalf("known peers after revoke = %+v", known)
	}
	if routes, _ := st.Routes(ctx); len(routes) != 0 {
		t.Fatalf("routes after revoke = %+v", routes)
	}
	if tokens, _ := st.ListTokens(ctx); len(tokens) != 0 {
		t.Fatalf("enroll tokens after revoke = %+v", tokens)
	}
	if _, _, err := st.GetNodeConfig(ctx, node.PeerID); err != store.ErrNotFound {
		t.Fatalf("node config after revoke = %v, want ErrNotFound", err)
	}
	// 幂等：再次吊销返回 0。
	if code, body := doJSON(t, env.client, http.MethodPost,
		env.srv.URL+"/v1/platform/teams/"+itoa(env.team.ID)+"/revoke-nodes", ""); code != http.StatusOK || body["revoked"].(float64) != 0 {
		t.Fatalf("second revoke = %d %v", code, body)
	}
	// 未知团队 404。
	if code, _ := doJSON(t, env.client, http.MethodPost,
		env.srv.URL+"/v1/platform/teams/999999/revoke-nodes", ""); code != http.StatusNotFound {
		t.Fatalf("revoke unknown team = %d", code)
	}

	code, body = doJSON(t, env.client, http.MethodGet,
		env.srv.URL+"/v1/platform/audit?scope=platform&action=platform.team.revoke_nodes", "")
	if code != http.StatusOK {
		t.Fatalf("revoke audit = %d %v", code, body)
	}
	if events, _ := body["events"].([]any); len(events) != 2 {
		t.Fatalf("revoke audit events = %v", body["events"])
	}
}
