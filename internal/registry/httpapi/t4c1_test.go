package httpapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/lanmusec/teleporter/internal/registry/sharedstate"
	"github.com/lanmusec/teleporter/internal/registry/store"
)

// newRedisAuthConfig 返回 miniredis 与 redis 会话后端配置（默认 private）。
func newRedisAuthConfig(t *testing.T) (*miniredis.Miniredis, AuthConfig) {
	t.Helper()
	mr := miniredis.RunT(t)
	return mr, AuthConfig{
		Mode:           ModePrivate,
		SessionBackend: SessionBackendRedis,
		Redis:          sharedstate.RedisConfig{Addr: mr.Addr()},
	}
}

// copyCookies 把 from 对 fromURL 的 Cookie 复制到 to 的 toURL（跨实例 HA
// 测试显式携带会话，不依赖 jar 忽略端口的行为）。
func copyCookies(t *testing.T, from *http.Client, fromURL string, to *http.Client, toURL string) {
	t.Helper()
	fu, err := url.Parse(fromURL)
	if err != nil {
		t.Fatal(err)
	}
	tu, err := url.Parse(toURL)
	if err != nil {
		t.Fatal(err)
	}
	cookies := from.Jar.Cookies(fu)
	if len(cookies) == 0 {
		t.Fatal("source client has no cookies")
	}
	to.Jar.SetCookies(tu, cookies)
}

// TestT4C1AuthConfigValidation 未知后端/redis 缺 addr 在构造时拒绝。
func TestT4C1AuthConfigValidation(t *testing.T) {
	if _, err := newAuthState(AuthConfig{SessionBackend: "bogus"}, store.NewMem(), discardLogger()); err == nil {
		t.Fatal("unknown session backend accepted")
	}
	if _, err := newAuthState(AuthConfig{SessionBackend: SessionBackendRedis}, store.NewMem(), discardLogger()); err == nil {
		t.Fatal("redis backend without addr accepted")
	}
}

// TestT4C1SharedSessionAndRevocation 两实例共享 Redis：A 登录的 Cookie 在 B
// 可用；A 改密撤销其它会话后 B 立即 401；A 轮换后的新会话在 B 同样可用。
func TestT4C1SharedSessionAndRevocation(t *testing.T) {
	st, _, _ := seedOwnerStore(t)
	_, cfg := newRedisAuthConfig(t)
	srvA := newTestServer(t, st, cfg)
	srvB := newTestServer(t, st, cfg)

	jarA, _ := loginAs(t, srvA, "admin", testPassword)
	// 显式把 A 的会话 Cookie 复制到 B 的客户端。
	clientB := newJarClient(t)
	copyCookies(t, jarA, srvA.URL, clientB, srvB.URL)
	if code, body := doJSON(t, clientB, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("session from A on B = %d %v", code, body)
	}

	// A 改密：撤销其它会话（包括复制到 B 的会话），当前会话轮换。
	code, body := doJSON(t, jarA, http.MethodPut, srvA.URL+"/v1/auth/password",
		`{"old_password":"`+testPassword+`","new_password":"newpassword123"}`)
	if code != http.StatusOK {
		t.Fatalf("change password = %d %v", code, body)
	}
	if code, _ := doJSON(t, clientB, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("revoked session on B = %d, want 401", code)
	}
	// 轮换后的新会话跨实例有效。
	clientB2 := newJarClient(t)
	copyCookies(t, jarA, srvA.URL, clientB2, srvB.URL)
	if code, body := doJSON(t, clientB2, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("rotated session on B = %d %v", code, body)
	}
}

// TestT4C1CrossInstanceDisableRevokes 账号禁用（DeleteByUser）跨实例立即生效。
func TestT4C1CrossInstanceDisableRevokes(t *testing.T) {
	st, owner, team := seedOwnerStore(t)
	member := mustCreateUser(t, st, "member", "member@example.com", true)
	if err := st.AddTeamMember(t.Context(), team.ID, member.ID, store.RoleViewer); err != nil {
		t.Fatal(err)
	}
	_, cfg := newRedisAuthConfig(t)
	srvA := newTestServer(t, st, cfg)
	srvB := newTestServer(t, st, cfg)
	ownerClient, _ := loginAs(t, srvA, owner.Username, testPassword)
	memberClient, _ := loginAs(t, srvB, "member", testPassword)
	if code, _ := doJSON(t, memberClient, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("member me = %d", code)
	}
	code, body := doJSON(t, ownerClient, http.MethodPut,
		srvA.URL+"/v1/users/"+itoa(member.ID)+"/disabled", `{"disabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("disable member = %d %v", code, body)
	}
	if code, _ := doJSON(t, memberClient, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("disabled member on B = %d, want 401", code)
	}
}

// TestT4C1RedisSessionCap 单用户 6+ 会话淘汰最旧（Redis 端 Lua 原子限流）。
func TestT4C1RedisSessionCap(t *testing.T) {
	st, _, _ := seedOwnerStore(t)
	_, cfg := newRedisAuthConfig(t)
	srv := newTestServer(t, st, cfg)
	var clients []*http.Client
	for i := 0; i < maxSessionsPerUser+2; i++ {
		client, _ := loginAs(t, srv, "admin", testPassword)
		clients = append(clients, client)
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < 2; i++ {
		if code, _ := doJSON(t, clients[i], http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
			t.Fatalf("old session %d = %d, want 401", i, code)
		}
	}
	if code, _ := doJSON(t, clients[len(clients)-1], http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("newest session = %d, want 200", code)
	}
}

// TestT4C1SharedRateLimit 注册限流跨实例共享（固定窗口 5/min/IP）。
func TestT4C1SharedRateLimit(t *testing.T) {
	mr, cfg := newRedisAuthConfig(t)
	_ = mr
	st, _, _ := seedOwnerStore(t)
	mail := &mailCapture{}
	cfg.Mode = ModeSaaS
	cfg.PublicBaseURL = "https://console.example.com"
	cfg.SendMail = mail.send
	srvA := newTestServer(t, st, cfg)
	srvB := newTestServer(t, st, cfg)
	servers := []string{srvA.URL, srvB.URL}
	for i := 0; i < signupRateLimit; i++ {
		body := `{"email":"ha-rate-` + itoa(uint64(i)) + `@example.com","password":"password123"}`
		if code, _ := doJSON(t, http.DefaultClient, http.MethodPost,
			servers[i%2]+"/v1/auth/signup", body); code != http.StatusAccepted {
			t.Fatalf("signup %d (%s) = %d, want 202", i, servers[i%2], code)
		}
	}
	// 第 6 次落另一实例也必须被共享计数拒绝。
	code, body := doJSON(t, http.DefaultClient, http.MethodPost, srvB.URL+"/v1/auth/signup",
		`{"email":"ha-rate-6@example.com","password":"password123"}`)
	if code != http.StatusTooManyRequests || body["error"] != "rate_limited" {
		t.Fatalf("shared signup limit = %d %v, want 429 rate_limited", code, body)
	}
}

// TestT4C1OIDCStartACallbackB OIDC state/nonce/PKCE flow 共享：A 发起、B 回调。
func TestT4C1OIDCStartACallbackB(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-ha-oidc", "ha-oidc@example.com", true, "HA OIDC")
	st := store.NewMem()
	_, cfg := newRedisAuthConfig(t)
	cfg.Mode = ModeSaaS
	cfg.OIDC = &OIDCConfig{
		Enabled:      true,
		Issuer:       idp.issuer(),
		ClientID:     mockIDPClientID,
		ClientSecret: mockIDPClientSecret,
		RedirectURL:  "https://console.example.com/v1/auth/oidc/callback",
	}
	srvA := newTestServer(t, st, cfg)
	srvB := newTestServer(t, st, cfg)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(srvA.URL + "/v1/auth/oidc/start")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("oidc start = %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Host == "" {
		t.Fatalf("start location = %q, %v", resp.Header.Get("Location"), err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatal("state missing")
	}
	idp.mu.Lock()
	idp.nonce = loc.Query().Get("nonce")
	idp.challenge = loc.Query().Get("code_challenge")
	idp.mu.Unlock()

	resp, err = client.Get(srvB.URL + "/v1/auth/oidc/callback?state=" +
		url.QueryEscape(state) + "&code=" + mockIDPCode)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Fatalf("callback on B = %d %q, want 302 /", resp.StatusCode, resp.Header.Get("Location"))
	}
	// 回调在 B 签发的会话在 A 也有效（Redis 共享）。
	if code, body := doJSON(t, client, http.MethodGet, srvA.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("oidc session on A = %d %v", code, body)
	}
	// state 重放失败（单次消费）。
	resp, err = client.Get(srvB.URL + "/v1/auth/oidc/callback?state=" +
		url.QueryEscape(state) + "&code=" + mockIDPCode)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Location"); !strings.HasPrefix(got, "/login?oidc_error="+oidcErrInvalidState) {
		t.Fatalf("replay redirect = %q, want invalid_state", got)
	}
}

// TestT4C1RedisDownFailClosed Redis 宕机：认证 503 storage_unavailable，
// 不回退内存。
func TestT4C1RedisDownFailClosed(t *testing.T) {
	mr, cfg := newRedisAuthConfig(t)
	st, _, _ := seedOwnerStore(t)
	srv := newTestServer(t, st, cfg)
	client, _ := loginAs(t, srv, "admin", testPassword)
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("me before redis down = %d", code)
	}
	mr.Close()
	code, body := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", "")
	if code != http.StatusServiceUnavailable || body["error"] != "storage_unavailable" {
		t.Fatalf("me with redis down = %d %v, want 503 storage_unavailable", code, body)
	}
	// 登录同样 fail-closed（限流/失败计数存储不可用），不回退内存。
	code, body = doJSON(t, http.DefaultClient, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":"`+testPassword+`"}`)
	if code != http.StatusServiceUnavailable || body["error"] != "storage_unavailable" {
		t.Fatalf("login with redis down = %d %v, want 503 storage_unavailable", code, body)
	}
}

// failRevokeSessionStore 模拟会话后端故障：DeleteByUser/DeleteByTeamUser 返回
// 错误，其余操作委托内存实现（用于验证密码回收顺序）。
type failRevokeSessionStore struct {
	sharedstate.SessionStore
	err error
}

func (f failRevokeSessionStore) DeleteByUser(context.Context, uint64, string) error {
	return f.err
}

func (f failRevokeSessionStore) DeleteByTeamUser(context.Context, uint64, uint64, string) error {
	return f.err
}

func (f failRevokeSessionStore) DeleteByTeam(context.Context, uint64) error { return f.err }

// TestT4C1RevocationFailureStillRevokesTokens 会话存储故障时，密码重置/改密
// 仍须删除 API Token 与用户令牌，然后返回 503。
func TestT4C1RevocationFailureStillRevokesTokens(t *testing.T) {
	ctx := context.Background()
	st, u, team := seedOwnerStore(t)
	tokHash := sha256.Sum256([]byte("api-token-raw"))
	if _, err := st.CreateAPITokenCapped(ctx, store.APIToken{
		UserID: u.ID, TeamID: team.ID, Name: "ci",
	}, tokHash[:], maxAPITokensPerUserTeam); err != nil {
		t.Fatal(err)
	}
	verifyHash := sha256.Sum256([]byte("verify-raw"))
	if err := st.CreateUserToken(ctx, store.UserToken{
		UserID: u.ID, Kind: store.UserTokenVerifyEmail, ExpiresAt: time.Now().Add(time.Hour),
	}, verifyHash[:]); err != nil {
		t.Fatal(err)
	}
	resetRaw := "reset-token-raw"
	resetHash := sha256.Sum256([]byte(resetRaw))
	if err := st.CreateUserToken(ctx, store.UserToken{
		UserID: u.ID, Kind: store.UserTokenResetPassword, ExpiresAt: time.Now().Add(time.Hour),
	}, resetHash[:]); err != nil {
		t.Fatal(err)
	}

	a, err := newAuthState(AuthConfig{
		Mode:          ModeSaaS,
		PublicBaseURL: "https://console.example.com",
		SendMail:      (&mailCapture{}).send,
	}, st, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	a.sessions = failRevokeSessionStore{SessionStore: sharedstate.NewMemorySessionStore(), err: errors.New("redis down")}

	mux := http.NewServeMux()
	registerPasswordResetRoutes(mux, a, discardLogger())
	req := httptest.NewRequest(http.MethodPost, "/v1/auth/password/reset",
		strings.NewReader(`{"token":`+quote(resetRaw)+`,"new_password":"newpassword123"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("reset with failing session store = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	// API Token 与用户令牌仍被删除（不被会话故障短路）。
	if toks, err := st.ListAPITokens(ctx, u.ID, team.ID); err != nil || len(toks) != 0 {
		t.Fatalf("api tokens after failed revoke = %d, %v", len(toks), err)
	}
	if _, err := st.ConsumeUserToken(ctx, store.UserTokenVerifyEmail, verifyHash[:], time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("verify token survived reset: err=%v", err)
	}

	// 改密路径：构造带会话上下文的请求直接调用 handler（重置已改密，重新加载
	// 用户以取得最新 bcrypt hash）。
	fresh, err := st.GetUserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	si := sessionInfo{
		Token: "session-token",
		Session: session{
			UserID: u.ID, ActiveTeamID: team.ID, Role: store.RoleOwner,
			CreatedAt: time.Now(), LastSeen: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		},
		User: fresh, Team: team,
	}
	// 再建一个 API Token，验证改密同样不跳过令牌撤销。
	if _, err := st.CreateAPITokenCapped(ctx, store.APIToken{
		UserID: u.ID, TeamID: team.ID, Name: "ci2",
	}, sha256Sum("api-token-raw-2"), maxAPITokensPerUserTeam); err != nil {
		t.Fatal(err)
	}
	pwReq := httptest.NewRequest(http.MethodPut, "/v1/auth/password",
		strings.NewReader(`{"old_password":"newpassword123","new_password":"newpassword456"}`))
	pwReq = pwReq.WithContext(context.WithValue(pwReq.Context(), ctxKey{}, si))
	pwRec := httptest.NewRecorder()
	a.handleChangePassword(pwRec, pwReq)
	if pwRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("change password with failing session store = %d, want 503: %s", pwRec.Code, pwRec.Body.String())
	}
	if toks, err := st.ListAPITokens(ctx, u.ID, team.ID); err != nil || len(toks) != 0 {
		t.Fatalf("api tokens after failed change revoke = %d, %v", len(toks), err)
	}
}

func sha256Sum(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}
