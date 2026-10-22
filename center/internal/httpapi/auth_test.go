package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func TestAuthMethods(t *testing.T) {
	st, _, _ := seedOwnerStore(t)
	private := newTestServer(t, st, AuthConfig{Mode: ModePrivate})
	code, body := doJSON(t, http.DefaultClient, http.MethodGet, private.URL+"/v1/auth/methods", "")
	if code != http.StatusOK {
		t.Fatalf("methods = %d", code)
	}
	if body["deployment_mode"] != "private" || body["signup_enabled"] != false ||
		body["mail_enabled"] != false || body["reset_enabled"] != false {
		t.Fatalf("private methods = %v", body)
	}
	if methods, _ := body["methods"].([]any); len(methods) != 1 || methods[0] != "local" {
		t.Fatalf("methods list = %v", body["methods"])
	}

	mail := &mailCapture{}
	saas := newTestServer(t, st, AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      mail.send,
	})
	code, body = doJSON(t, http.DefaultClient, http.MethodGet, saas.URL+"/v1/auth/methods", "")
	if code != http.StatusOK || body["signup_enabled"] != true || body["mail_enabled"] != true ||
		body["deployment_mode"] != "saas" {
		t.Fatalf("saas methods = %d %v", code, body)
	}

	// saas 未配置 SMTP：注册 fail-closed。
	saasNoMail := newTestServer(t, st, AuthConfig{Mode: ModeSaaS})
	code, body = doJSON(t, http.DefaultClient, http.MethodGet, saasNoMail.URL+"/v1/auth/methods", "")
	if code != http.StatusOK || body["signup_enabled"] != false {
		t.Fatalf("saas no-mail methods = %d %v", code, body)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, saasNoMail.URL+"/v1/auth/signup",
		`{"email":"a@example.com","password":"password123"}`); code != http.StatusForbidden {
		t.Fatalf("signup disabled = %d, want 403", code)
	}
}

func TestAuthLoginFlow(t *testing.T) {
	st, _, team := seedOwnerStore(t)
	srv := newTestServer(t, st, AuthConfig{Mode: ModePrivate})

	if code, _ := doJSON(t, http.DefaultClient, http.MethodGet, srv.URL+"/v1/healthz", ""); code != http.StatusOK {
		t.Fatalf("healthz = %d", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodGet, srv.URL+"/v1/networks", ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated networks = %d, want 401", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"wrong"}`); code != http.StatusUnauthorized {
		t.Fatalf("bad password = %d, want 401", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"ghost","password":"password123"}`); code != http.StatusUnauthorized {
		t.Fatalf("bad user = %d, want 401", code)
	}
	// 原始登录响应：检查 Set-Cookie 属性（cookie jar 不保留这些属性）。
	rawResp, err := http.Post(srv.URL+"/v1/auth/local/login", "application/json",
		strings.NewReader(`{"email_or_username":"admin@example.com","password":"password123"}`))
	if err != nil {
		t.Fatal(err)
	}
	rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw login = %d", rawResp.StatusCode)
	}
	var sess *http.Cookie
	for _, c := range rawResp.Cookies() {
		if c.Name == sessionCookieName {
			sess = c
		}
	}
	if sess == nil || len(sess.Value) != 64 {
		t.Fatalf("session cookie = %+v", sess)
	}
	if !sess.HttpOnly || sess.SameSite != http.SameSiteLaxMode || sess.Path != "/" ||
		sess.MaxAge != int(sessionAbsoluteTTL/time.Second) {
		t.Fatalf("cookie attributes = %+v", sess)
	}

	jar := newJarClient(t)
	code, body := doJSON(t, jar, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin@example.com","password":"password123"}`)
	if code != http.StatusOK {
		t.Fatalf("login = %d %v", code, body)
	}
	user, _ := body["user"].(map[string]any)
	if user["username"] != "admin" || user["email"] != "admin@example.com" || user["email_verified"] != true {
		t.Fatalf("login user = %v", body["user"])
	}
	active, _ := body["active_team"].(map[string]any)
	if active["id"].(float64) != float64(team.ID) || active["role"] != "owner" {
		t.Fatalf("login active_team = %v", body["active_team"])
	}

	code, body = doJSON(t, jar, http.MethodGet, srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("me = %d", code)
	}
	if teams, _ := body["teams"].([]any); len(teams) != 1 {
		t.Fatalf("me teams = %v", body["teams"])
	}
	if code, _ := doJSON(t, jar, http.MethodGet, srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("authed networks = %d", code)
	}
	// 旧端点已移除（已登录 → 404）。
	if code, _ := doJSON(t, jar, http.MethodPost, srv.URL+"/v1/login",
		`{"username":"admin","password":"password123"}`); code != http.StatusNotFound {
		t.Fatalf("legacy /v1/login = %d, want 404", code)
	}
	if code, _ := doJSON(t, jar, http.MethodPut, srv.URL+"/v1/admin/password",
		`{"old_password":"x","new_password":"password123"}`); code != http.StatusNotFound {
		t.Fatalf("legacy /v1/admin/password = %d, want 404", code)
	}

	if code, _ := doJSON(t, jar, http.MethodPost, srv.URL+"/v1/logout", ""); code != http.StatusOK {
		t.Fatalf("logout = %d", code)
	}
	if code, _ := doJSON(t, jar, http.MethodGet, srv.URL+"/v1/networks", ""); code != http.StatusUnauthorized {
		t.Fatalf("after logout = %d, want 401", code)
	}
}

func TestLoginFailureDelay(t *testing.T) {
	a, err := newAuthState(AuthConfig{}, store.NewMem(), discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ip := "192.0.2.1"
	if d, err := a.failureDelay(ctx, ip); err != nil || d != 0 {
		t.Fatalf("initial delay = %v, %v", d, err)
	}
	if err := a.recordFailure(ctx, "ip:"+ip); err != nil {
		t.Fatal(err)
	}
	if d, err := a.failureDelay(ctx, ip); err != nil || d != loginDelayStep {
		t.Fatalf("delay after 1 = %v, %v", d, err)
	}
	for i := 0; i < 20; i++ {
		if err := a.recordFailure(ctx, "ip:"+ip); err != nil {
			t.Fatal(err)
		}
	}
	if d, err := a.failureDelay(ctx, ip); err != nil || d != maxLoginDelay {
		t.Fatalf("delay cap = %v, %v", d, err)
	}
	if err := a.resetFailures(ctx, "ip:"+ip); err != nil {
		t.Fatal(err)
	}
	if d, err := a.failureDelay(ctx, ip); err != nil || d != 0 {
		t.Fatalf("delay after reset = %v, %v", d, err)
	}
}

func TestUserLockout(t *testing.T) {
	a, _ := newAuthState(AuthConfig{}, store.NewMem(), discardLogger())
	ctx := context.Background()
	if locked, err := a.userLocked(ctx, 7); err != nil || locked {
		t.Fatal("unexpected lock")
	}
	for i := 0; i < maxUserFails; i++ {
		if err := a.recordFailure(ctx, "user:7"); err != nil {
			t.Fatal(err)
		}
	}
	if locked, err := a.userLocked(ctx, 7); err != nil || !locked {
		t.Fatal("want locked after 10 failures")
	}
	if locked, err := a.userLocked(ctx, 8); err != nil || locked {
		t.Fatal("other user must not be locked")
	}
}

func TestSignupVerifyLogin(t *testing.T) {
	st := store.NewMem()
	mail := &mailCapture{}
	srv := newTestServer(t, st, AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      mail.send,
	})

	// 注册：202；用户 + 个人团队 + owner 同事务创建；不自动登录。
	code, body := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/signup",
		`{"email":"New@Example.COM","password":"password123"}`)
	if code != http.StatusAccepted {
		t.Fatalf("signup = %d %v", code, body)
	}
	if mail.count() != 1 || mail.lastTo() != "new@example.com" {
		t.Fatalf("verification mail = %d to %q", mail.count(), mail.lastTo())
	}
	u, err := st.GetUserByUsernameOrEmail(context.Background(), "new@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "new" || u.Email != "new@example.com" || u.EmailVerified {
		t.Fatalf("signup user = %+v", u)
	}
	teams, _ := st.ListTeamsForUser(context.Background(), u.ID)
	if len(teams) != 1 || teams[0].Kind != store.TeamPersonal {
		t.Fatalf("personal team = %+v", teams)
	}

	// 重复注册：同一 202，不泄露，且重发验证（旧令牌失效）。
	code, _ = doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/signup",
		`{"email":"new@example.com","password":"password123"}`)
	if code != http.StatusAccepted {
		t.Fatalf("duplicate signup = %d", code)
	}
	if mail.count() != 2 {
		t.Fatalf("resend count = %d, want 2", mail.count())
	}
	token := mail.lastToken()
	if token == "" {
		t.Fatal("missing verify token")
	}

	// 未验证登录：允许但受限（仅 me/verify/password/logout）。
	client, _ := loginAs(t, srv, "new@example.com", "password123")
	code, body = doJSON(t, client, http.MethodGet, srv.URL+"/v1/networks", "")
	if code != http.StatusForbidden || body["error"] != "email_unverified" {
		t.Fatalf("unverified business = %d %v", code, body)
	}
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("unverified me = %d", code)
	}

	// 验证（公开端点，单次）。
	code, _ = doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email",
		`{"token":`+quote(token)+`}`)
	if code != http.StatusOK {
		t.Fatalf("verify = %d", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email",
		`{"token":`+quote(token)+`}`); code != http.StatusBadRequest {
		t.Fatalf("reuse verify = %d, want 400", code)
	}
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("verified networks = %d", code)
	}
	// 重新登录不再受限。
	client2, body := loginAs(t, srv, "new@example.com", "password123")
	if u, _ := body["user"].(map[string]any); u["email_verified"] != true {
		t.Fatalf("login user = %v", body["user"])
	}
	if code, _ := doJSON(t, client2, http.MethodGet, srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("fresh login networks = %d", code)
	}
}

func TestResendVerificationInvalidatesOldToken(t *testing.T) {
	st := store.NewMem()
	mail := &mailCapture{}
	srv := newTestServer(t, st, AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      mail.send,
	})
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/signup",
		`{"email":"resend@example.com","password":"password123"}`); code != http.StatusAccepted {
		t.Fatalf("signup = %d", code)
	}
	first := mail.lastToken()
	if first == "" {
		t.Fatal("missing first token")
	}
	// 未注册邮箱同样恒 202。
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email/resend",
		`{"email":"ghost@example.com"}`); code != http.StatusAccepted {
		t.Fatalf("resend unknown = %d, want 202", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email/resend",
		`{"email":"resend@example.com"}`); code != http.StatusAccepted {
		t.Fatalf("resend = %d, want 202", code)
	}
	second := mail.lastToken()
	if second == "" || second == first {
		t.Fatalf("resend token = %q, want rotated", second)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email",
		`{"token":`+quote(first)+`}`); code != http.StatusBadRequest {
		t.Fatalf("old token after resend = %d, want 400", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email",
		`{"token":`+quote(second)+`}`); code != http.StatusOK {
		t.Fatalf("new token = %d, want 200", code)
	}
}

func TestPrivateEmailVerificationNotEnforced(t *testing.T) {
	// private 种子管理员可无邮箱：邮箱验证仅 saas 强制。
	st := store.NewMem()
	u := mustCreateUser(t, st, "admin", "", false)
	mustCreateTeam(t, st, u.ID, "priv-team", store.TeamOrg)
	srv := newTestServer(t, st, AuthConfig{Mode: ModePrivate})
	client, _ := loginAs(t, srv, "admin", testPassword)
	if code, body := doJSON(t, client, http.MethodGet, srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("private unverified-email business = %d %v", code, body)
	}
}

func TestSignupPrivateNotFound(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	code, _ := doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/signup",
		`{"email":"x@example.com","password":"password123"}`)
	if code != http.StatusNotFound {
		t.Fatalf("private signup = %d, want 404", code)
	}
}

func TestRestrictedMustChangePassword(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/users",
		`{"username":"bob","password":"initial123","role":"operator"}`)
	if code != http.StatusOK {
		t.Fatalf("create user = %d %v", code, body)
	}
	bob, _ := loginAs(t, env.srv, "bob", "initial123")
	code, body = doJSON(t, bob, http.MethodGet, env.srv.URL+"/v1/networks", "")
	if code != http.StatusForbidden || body["error"] != "password_change_required" {
		t.Fatalf("must-change business = %d %v", code, body)
	}
	// 允许 me / password / logout。
	code, body = doJSON(t, bob, http.MethodGet, env.srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("must-change me = %d", code)
	}
	if u, _ := body["user"].(map[string]any); u["must_change_password"] != true {
		t.Fatalf("me user = %v", body["user"])
	}
	code, body = doJSON(t, bob, http.MethodPut, env.srv.URL+"/v1/auth/password",
		`{"old_password":"initial123","new_password":"changed123"}`)
	if code != http.StatusOK {
		t.Fatalf("change password = %d %v", code, body)
	}
	if code, _ := doJSON(t, bob, http.MethodGet, env.srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("after password change networks = %d", code)
	}
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"bob","password":"initial123"}`); code != http.StatusUnauthorized {
		t.Fatalf("old password login = %d, want 401", code)
	}
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	other, _ := loginAs(t, env.srv, "admin", testPassword)
	if code, _ := doJSON(t, other, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("other session me = %d", code)
	}
	code, body := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/auth/password",
		`{"old_password":"password123","new_password":"newpassword123"}`)
	if code != http.StatusOK {
		t.Fatalf("change password = %d %v", code, body)
	}
	// 当前会话换发 token 后仍有效；其它会话失效。
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("current session after change = %d", code)
	}
	if code, _ := doJSON(t, other, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("other session after change = %d, want 401", code)
	}
}

func TestSwitchTeam(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	second := mustCreateTeam(t, env.st, env.user.ID, "second-team", store.TeamOrg)

	code, body := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/switch-team",
		`{"team_id":`+itoa(second.ID)+`}`)
	if code != http.StatusOK {
		t.Fatalf("switch = %d %v", code, body)
	}
	active, _ := body["active_team"].(map[string]any)
	if active["id"].(float64) != float64(second.ID) || active["role"] != "owner" {
		t.Fatalf("active_team = %v", body["active_team"])
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("me after switch = %d", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodPost, env.srv.URL+"/v1/auth/switch-team",
		`{"team_id":9999}`); code != http.StatusNotFound {
		t.Fatalf("switch unknown = %d, want 404", code)
	}

	// private：切换团队 404。
	priv := newAuthedEnv(t, ModePrivate)
	if code, _ := doJSON(t, priv.client, http.MethodPost, priv.srv.URL+"/v1/auth/switch-team",
		`{"team_id":`+itoa(priv.team.ID)+`}`); code != http.StatusNotFound {
		t.Fatalf("private switch = %d, want 404", code)
	}
}

func TestSessionCapAndIdleExpiry(t *testing.T) {
	a, err := newAuthState(AuthConfig{}, store.NewMem(), discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	u := store.User{ID: 1, Username: "u"}
	team := store.Team{ID: 2}
	var tokens []string
	for i := 0; i < maxSessionsPerUser+2; i++ {
		rec := httptest.NewRecorder()
		tok, err := a.issueSession(ctx, rec, u, team, store.RoleOwner, "local", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, tok)
		if i > 0 {
			time.Sleep(time.Millisecond) // 保证 CreatedAt 单调
		}
	}
	if _, _, ok, err := a.loadSession(reqWithCookie(tokens[0])); err != nil || ok {
		t.Fatalf("oldest session should be evicted: ok=%v err=%v", ok, err)
	}
	// 空闲超时：直接写入一个 LastSeen 超过 30m 的会话。
	idleToken := "idle-session-token"
	now := time.Now()
	if err := a.sessions.Create(ctx, idleToken, session{
		UserID:       1,
		ActiveTeamID: 2,
		CreatedAt:    now.Add(-time.Hour),
		LastSeen:     now.Add(-sessionIdleTTL - time.Minute),
		ExpiresAt:    now.Add(sessionAbsoluteTTL),
	}, time.Now(), maxSessionsPerUser); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := a.loadSession(reqWithCookie(idleToken)); err != nil || ok {
		t.Fatalf("idle session should expire: ok=%v err=%v", ok, err)
	}
}

func TestOriginCheck(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/v1/networks", strings.NewReader(`{"id":"x"}`))
	req.Header.Set("Origin", "https://evil.example")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin write = %d, want 403", resp.StatusCode)
	}

	// 反向代理常用 `Host $host`（省略端口）：同主机不同端口不应判为跨站。
	host := mustParseURL(t, env.srv.URL).Hostname()
	req2, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/v1/networks", strings.NewReader(`{"id":"origin-ok"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Origin", "http://"+host+":9999")
	resp2, err := env.client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("same-host different-port write = %d, want 200", resp2.StatusCode)
	}
}

func TestCookieWriteRequiresOrigin(t *testing.T) {
	env := newAuthedEnv(t, ModePrivate)

	// 携带会话 Cookie 的写请求缺少 Origin/Referer → 403（CSRF）。
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/v1/networks",
		strings.NewReader(`{"id":"csrf-blocked"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("authenticated POST without Origin = %d, want 403", resp.StatusCode)
	}
	// 公开端点若带会话 Cookie 同样要求同源（例如 logout）。
	req, _ = http.NewRequest(http.MethodPost, env.srv.URL+"/v1/logout", nil)
	resp, err = env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie-authenticated public POST without Origin = %d, want 403", resp.StatusCode)
	}
	// Referer 可作为 Origin 的回退（同源）。
	req, _ = http.NewRequest(http.MethodPost, env.srv.URL+"/v1/networks",
		strings.NewReader(`{"id":"referer-ok"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Referer", env.srv.URL+"/networks")
	resp, err = env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin Referer write = %d, want 200", resp.StatusCode)
	}

	// 公开登录端点无需会话时仍可无 Origin 调用（CLI/测试）。
	req, _ = http.NewRequest(http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		strings.NewReader(`{"email_or_username":"admin","password":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("public login without Origin = %d, want 200", resp.StatusCode)
	}
	// GET 无 Origin 仍允许。
	req, _ = http.NewRequest(http.MethodGet, env.srv.URL+"/v1/auth/me", nil)
	resp, err = env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET without Origin = %d, want 200", resp.StatusCode)
	}
}

func TestSignupRateLimit(t *testing.T) {
	st := store.NewMem()
	mail := &mailCapture{}
	srv := newTestServer(t, st, AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      mail.send,
	})
	for i := 0; i < signupRateLimit; i++ {
		code, body := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/signup",
			fmt.Sprintf(`{"email":"rate%d@example.com","password":"password123"}`, i))
		if code != http.StatusAccepted {
			t.Fatalf("signup %d = %d %v", i, code, body)
		}
	}
	code, body := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/signup",
		`{"email":"rate-over@example.com","password":"password123"}`)
	if code != http.StatusTooManyRequests || body["error"] != "rate_limited" {
		t.Fatalf("6th signup = %d %v, want 429 rate_limited", code, body)
	}
	// resend 使用独立桶，不被 signup 配额影响。
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email/resend",
		`{"email":"ghost@example.com"}`); code != http.StatusAccepted {
		t.Fatalf("resend after signup limit = %d, want 202", code)
	}
}

func TestResendRateLimit(t *testing.T) {
	st := store.NewMem()
	srv := newTestServer(t, st, AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      (&mailCapture{}).send,
	})
	for i := 0; i < resendRateLimit; i++ {
		code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email/resend",
			`{"email":"ghost@example.com"}`)
		if code != http.StatusAccepted {
			t.Fatalf("resend %d = %d, want 202", i, code)
		}
	}
	code, body := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/verify-email/resend",
		`{"email":"ghost@example.com"}`)
	if code != http.StatusTooManyRequests || body["error"] != "rate_limited" {
		t.Fatalf("6th resend = %d %v, want 429 rate_limited", code, body)
	}
	// signup 桶独立。
	if code, _ := doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/signup",
		`{"email":"independent@example.com","password":"password123"}`); code != http.StatusAccepted {
		t.Fatalf("signup after resend limit = %d, want 202", code)
	}
}

func TestClientIPUsesLastForwardedFor(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://tcenter/v1/healthz", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	// 客户端可伪造左侧条目；只有代理追加（最右）的值可信。
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7, 10.0.0.5")
	if got := clientIP(r); got != "10.0.0.5" {
		t.Fatalf("clientIP(spoofed xff) = %q, want 10.0.0.5", got)
	}
	r.Header.Del("X-Forwarded-For")
	if got := clientIP(r); got != "127.0.0.1" {
		t.Fatalf("clientIP(remote addr) = %q, want 127.0.0.1", got)
	}
}
