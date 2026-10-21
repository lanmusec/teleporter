package httpapi

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/sharedstate"
	"github.com/lanmusec/teleporter/internal/registry/store"
)

// —— 测试用 OIDC IdP（discovery + JWKS + token endpoint）——

const (
	mockIDPClientID     = "test-client"
	mockIDPClientSecret = "test-secret"
	mockIDPCode         = "test-code"
)

type mockIDP struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu              sync.Mutex
	nonce           string // 最近一次授权请求的 nonce
	challenge       string // 最近一次授权请求的 PKCE S256 challenge
	subject         string
	email           string
	emailVerified   bool
	name            string
	tokenErr        bool
	brokenDiscovery bool
	badSignature    bool
	overrideNonce   string
	overrideIssuer  string
	overrideEmailV  *bool
	overrideAud     string
	expiredToken    bool
	tokenCalls      int
	pkceOK          bool
}

func newMockIDP(t *testing.T) *mockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIDP{key: key, subject: "sub-default", email: "user@example.com", emailVerified: true, name: "Test User"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", m.handleDiscovery)
	mux.HandleFunc("/jwks", m.handleJWKS)
	mux.HandleFunc("/authorize", m.handleAuthorize)
	mux.HandleFunc("/token", m.handleToken)
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIDP) issuer() string { return m.srv.URL }

func (m *mockIDP) setIdentity(subject, email string, verified bool, name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subject, m.email, m.emailVerified, m.name = subject, email, verified, name
}

func (m *mockIDP) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	broken := m.brokenDiscovery
	m.mu.Unlock()
	if broken {
		http.Error(w, "discovery down", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                m.srv.URL,
		"authorization_endpoint":                m.srv.URL + "/authorize",
		"token_endpoint":                        m.srv.URL + "/token",
		"jwks_uri":                              m.srv.URL + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (m *mockIDP) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := m.key.PublicKey
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": "test-key",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

func (m *mockIDP) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	m.mu.Lock()
	m.nonce = q.Get("nonce")
	m.challenge = q.Get("code_challenge")
	m.mu.Unlock()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Host == "" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	rq := redirect.Query()
	rq.Set("code", mockIDPCode)
	rq.Set("state", q.Get("state"))
	redirect.RawQuery = rq.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (m *mockIDP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.tokenCalls++
	errDown := m.tokenErr
	challenge := m.challenge
	if r.Form.Get("code") != mockIDPCode {
		errDown = true
	}
	if got := s256Challenge(r.Form.Get("code_verifier")); got == "" || got != challenge {
		m.pkceOK = false
		errDown = true
	} else {
		m.pkceOK = true
	}
	m.mu.Unlock()
	if errDown {
		http.Error(w, "token exchange failed", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "access-token",
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     m.signIDToken(),
	})
}

func s256Challenge(verifier string) string {
	if verifier == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (m *mockIDP) signIDToken() string {
	m.mu.Lock()
	claims := map[string]any{
		"iss":            m.srv.URL,
		"aud":            mockIDPClientID,
		"sub":            m.subject,
		"iat":            time.Now().Add(-time.Minute).Unix(),
		"exp":            time.Now().Add(5 * time.Minute).Unix(),
		"nonce":          m.nonce,
		"email":          m.email,
		"email_verified": m.emailVerified,
		"name":           m.name,
	}
	if m.overrideNonce != "" {
		claims["nonce"] = m.overrideNonce
	}
	if m.overrideIssuer != "" {
		claims["iss"] = m.overrideIssuer
	}
	if m.overrideAud != "" {
		claims["aud"] = m.overrideAud
	}
	if m.expiredToken {
		claims["exp"] = time.Now().Add(-time.Minute).Unix()
	}
	if m.overrideEmailV != nil {
		claims["email_verified"] = *m.overrideEmailV
	}
	broken := m.badSignature
	m.mu.Unlock()

	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "test-key"})
	payload, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	if broken {
		sig[0] ^= 0xff
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// beginOIDC 发起 start 并解析 IdP 授权 URL；返回 state 与回调 URL。
func beginOIDC(t *testing.T, idp *mockIDP, client *http.Client, baseURL, startPath string) (string, string) {
	t.Helper()
	resp := getNoRedirect(t, client, baseURL+startPath)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("start = %d, want 302", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	if loc.Host != mustParseURL(t, idp.srv.URL).Host || loc.Path != "/authorize" {
		t.Fatalf("start redirect = %s, want IdP authorize", loc)
	}
	q := loc.Query()
	if q.Get("client_id") != mockIDPClientID || q.Get("response_type") != "code" {
		t.Fatalf("authorize query = %v", q)
	}
	if scope := q.Get("scope"); !strings.Contains(scope, "openid") || !strings.Contains(scope, "email") {
		t.Fatalf("scope = %q, want openid+email", scope)
	}
	state := q.Get("state")
	if state == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize query missing state/nonce/PKCE: %v", q)
	}
	var stateCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || stateCookie.Value != state || !stateCookie.HttpOnly ||
		stateCookie.Path != oidcStateCookiePath || stateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("state cookie = %+v, want state %q HttpOnly Path %q SameSite=Lax", stateCookie, state, oidcStateCookiePath)
	}
	// 模拟 IdP 授权端点：记录 nonce/PKCE challenge 供 token 端点校验。
	idp.mu.Lock()
	idp.nonce = q.Get("nonce")
	idp.challenge = q.Get("code_challenge")
	idp.mu.Unlock()
	return state, baseURL + "/v1/auth/oidc/callback?state=" + url.QueryEscape(state) + "&code=" + mockIDPCode
}

func getNoRedirect(t *testing.T, client *http.Client, raw string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp
}

func oidcTestClient(t *testing.T) *http.Client {
	t.Helper()
	c := newJarClient(t)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// newOIDCTestServer 创建带 OIDC 配置的测试服务（redirect_url 指向自身回调）。
func newOIDCTestServer(t *testing.T, st store.Store, mode DeploymentMode, idp *mockIDP, mutate func(*OIDCConfig)) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + ln.Addr().String()
	cfg := &OIDCConfig{
		Enabled:      true,
		Issuer:       idp.issuer(),
		ClientID:     mockIDPClientID,
		ClientSecret: mockIDPClientSecret,
		RedirectURL:  baseURL + "/v1/auth/oidc/callback",
	}
	if mutate != nil {
		mutate(cfg)
	}
	h, err := Handler(Options{
		Store:  st,
		Log:    discardLogger(),
		Auth:   AuthConfig{Mode: mode, OIDC: cfg},
		PeerID: "test-peer",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func seedIdentityUser(t *testing.T, st store.Store, idp *mockIDP, username, email, subject string) (store.User, store.Team) {
	t.Helper()
	u := mustCreateUser(t, st, username, email, true)
	team := mustCreateTeam(t, st, u.ID, "team-"+username, store.TeamOrg)
	if err := st.CreateUserIdentity(t.Context(), store.UserIdentity{
		Issuer: idp.issuer(), Subject: subject, UserID: u.ID, Email: email,
	}); err != nil {
		t.Fatal(err)
	}
	return u, team
}

func oidcErrorFromLocation(t *testing.T, resp *http.Response) string {
	t.Helper()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d, want 302", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	if loc.Path != "/login" {
		t.Fatalf("error redirect path = %q, want /login (got %s)", loc.Path, loc)
	}
	return loc.Query().Get("oidc_error")
}

// —— 测试 ——

func TestOIDCMethods(t *testing.T) {
	idp := newMockIDP(t)
	srv := newOIDCTestServer(t, store.NewMem(), ModeSaaS, idp, func(c *OIDCConfig) { c.Label = "企业登录" })
	_, body := doJSON(t, http.DefaultClient, http.MethodGet, srv.URL+"/v1/auth/methods", "")
	methods, _ := body["methods"].([]any)
	found := false
	for _, m := range methods {
		if m == "oidc" {
			found = true
		}
	}
	if !found {
		t.Fatalf("methods = %v, want oidc", methods)
	}
	oidc, _ := body["oidc"].(map[string]any)
	if oidc["enabled"] != true || oidc["label"] != "企业登录" || oidc["start_url"] != "/v1/auth/oidc/start" {
		t.Fatalf("oidc methods payload = %v", oidc)
	}

	// 未启用时不暴露 oidc。
	disabled := newTestServer(t, store.NewMem(), AuthConfig{Mode: ModeSaaS})
	_, body = doJSON(t, http.DefaultClient, http.MethodGet, disabled.URL+"/v1/auth/methods", "")
	if _, ok := body["oidc"]; ok {
		t.Fatalf("disabled oidc still exposed: %v", body)
	}
	if ms, _ := body["methods"].([]any); len(ms) != 1 || ms[0] != "local" {
		t.Fatalf("methods(disabled) = %v", ms)
	}
}

func TestOIDCLoginExistingIdentity(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-1", "alice@example.com", true, "Alice")
	st := store.NewMem()
	u, _ := seedIdentityUser(t, st, idp, "alice", "alice@example.com", "sub-1")
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)

	client := oidcTestClient(t)
	state, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	// state Cookie 已下发（HttpOnly、Path 限定）。
	var stateCookie *http.Cookie
	for _, c := range client.Jar.Cookies(mustParseURL(t, srv.URL+"/v1/auth/oidc/start")) {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || stateCookie.Value != state {
		t.Fatalf("state cookie = %+v, want state %q", stateCookie, state)
	}

	resp := getNoRedirect(t, client, callback)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d, want 302", resp.StatusCode)
	}
	if loc, _ := resp.Location(); loc == nil || loc.Path != "/" {
		t.Fatalf("callback redirect = %v, want /", loc)
	}
	me := getNoRedirect(t, client, srv.URL+"/v1/auth/me")
	if me.StatusCode != http.StatusOK {
		t.Fatalf("me = %d, want 200", me.StatusCode)
	}
	if idp.tokenCalls != 1 || !idp.pkceOK {
		t.Fatalf("token calls = %d, pkceOK = %v", idp.tokenCalls, idp.pkceOK)
	}
	_ = u
}

func TestOIDCAutoProvisionSaaS(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-saas", "New.User@Example.com", true, "New User")
	st := store.NewMem()
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)

	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	resp := getNoRedirect(t, client, callback)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d, want 302", resp.StatusCode)
	}
	if loc, _ := resp.Location(); loc == nil || loc.Path != "/" {
		t.Fatalf("callback redirect = %v, want /", loc)
	}
	u, err := st.GetUserByUsernameOrEmail(t.Context(), "new.user@example.com")
	if err != nil {
		t.Fatalf("auto-provisioned user: %v", err)
	}
	if !u.EmailVerified || u.PasswordHash != "" || u.DisplayName != "New User" || u.Email != "new.user@example.com" {
		t.Fatalf("auto-provisioned user = %+v", u)
	}
	teams, err := st.ListTeamsForUser(t.Context(), u.ID)
	if err != nil || len(teams) != 1 || teams[0].Kind != store.TeamPersonal {
		t.Fatalf("teams = %+v, %v; want one personal team", teams, err)
	}
	if m, err := st.GetTeamMember(t.Context(), teams[0].ID, u.ID); err != nil || m.Role != store.RoleOwner {
		t.Fatalf("personal member = %+v, %v; want owner", m, err)
	}
	if ident, err := st.GetUserIdentity(t.Context(), idp.issuer(), "sub-saas"); err != nil || ident.UserID != u.ID {
		t.Fatalf("identity = %+v, %v", ident, err)
	}
	me := getNoRedirect(t, client, srv.URL+"/v1/auth/me")
	if me.StatusCode != http.StatusOK {
		t.Fatalf("me = %d", me.StatusCode)
	}
}

func TestOIDCAutoProvisionPrivatePolicy(t *testing.T) {
	idp := newMockIDP(t)
	st := store.NewMem()
	admin := mustCreateUser(t, st, "priv-admin", "admin@example.com", true)
	defTeam := mustCreateTeam(t, st, admin.ID, "default", store.TeamOrg)

	// 默认 auto_provision=false：未绑定身份拒绝登录。
	idp.setIdentity("sub-priv", "priv@example.com", true, "Priv")
	srv := newOIDCTestServer(t, st, ModePrivate, idp, nil)
	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrNotProvisioned {
		t.Fatalf("private default = %q, want %q", code, oidcErrNotProvisioned)
	}
	if _, err := st.GetUserByUsernameOrEmail(t.Context(), "priv@example.com"); err == nil {
		t.Fatal("user must not be provisioned when auto_provision=false")
	}

	// 显式开启：加入唯一默认团队，使用 default_role。
	yes := true
	srv2 := newOIDCTestServer(t, st, ModePrivate, idp, func(c *OIDCConfig) {
		c.AutoProvision = &yes
		c.DefaultRole = store.RoleOperator
	})
	client2 := oidcTestClient(t)
	_, callback2 := beginOIDC(t, idp, client2, srv2.URL, "/v1/auth/oidc/start")
	resp := getNoRedirect(t, client2, callback2)
	if loc, _ := resp.Location(); resp.StatusCode != http.StatusFound || loc == nil || loc.Path != "/" {
		t.Fatalf("private auto-provision callback = %d %v", resp.StatusCode, loc)
	}
	u, err := st.GetUserByUsernameOrEmail(t.Context(), "priv@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if m, err := st.GetTeamMember(t.Context(), defTeam.ID, u.ID); err != nil || m.Role != store.RoleOperator {
		t.Fatalf("private member = %+v, %v; want operator", m, err)
	}
	me := getNoRedirect(t, client2, srv2.URL+"/v1/auth/me")
	if me.StatusCode != http.StatusOK {
		t.Fatalf("private me = %d", me.StatusCode)
	}
}

func TestOIDCEmailVerifiedRequired(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-unverified", "unverified@example.com", false, "U")
	st := store.NewMem()
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)
	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrEmailUnverified {
		t.Fatalf("code = %q, want %q", code, oidcErrEmailUnverified)
	}
	if _, err := st.GetUserByUsernameOrEmail(t.Context(), "unverified@example.com"); err == nil {
		t.Fatal("unverified email must not provision a user")
	}
}

func TestOIDCExistingEmailNoAutoLink(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-taken", "taken@example.com", true, "T")
	st := store.NewMem()
	existing := mustCreateUser(t, st, "taken", "taken@example.com", true)
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)
	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrAccountExists {
		t.Fatalf("code = %q, want %q", code, oidcErrAccountExists)
	}
	if _, err := st.GetUserIdentity(t.Context(), idp.issuer(), "sub-taken"); err == nil {
		t.Fatal("must not auto-link identity by email")
	}
	if users, _ := st.ListUsers(t.Context()); len(users) != 1 || users[0].ID != existing.ID {
		t.Fatalf("no user should be created, users = %+v", users)
	}
}

func TestOIDCLinkFlow(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-link", "link@example.com", true, "Link User")
	st := store.NewMem()
	u, _ := seedIdentityUser(t, st, idp, "linker", "linker@example.com", "unused")
	_ = u
	// 删除 seed 的无关身份，只保留链接测试身份。
	if err := st.DeleteUserIdentity(t.Context(), idp.issuer(), "unused"); err != nil {
		t.Fatal(err)
	}
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)
	client, _ := loginAs(t, srv, "linker", testPassword)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/link/start")
	resp := getNoRedirect(t, client, callback)
	if loc, _ := resp.Location(); resp.StatusCode != http.StatusFound || loc == nil || loc.Path != "/" {
		t.Fatalf("link callback = %d %v", resp.StatusCode, loc)
	}
	ident, err := st.GetUserIdentity(t.Context(), idp.issuer(), "sub-link")
	if err != nil || ident.UserID != u.ID || ident.Email != "link@example.com" {
		t.Fatalf("linked identity = %+v, %v", ident, err)
	}

	// 幂等：同一身份再次绑定成功。
	_, callback = beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/link/start")
	resp = getNoRedirect(t, client, callback)
	if loc, _ := resp.Location(); loc == nil || loc.Path != "/" {
		t.Fatalf("idempotent link = %d %v", resp.StatusCode, loc)
	}

	// 同一用户绑定另一个 subject：拒绝。
	idp.setIdentity("sub-link-2", "link@example.com", true, "Link User")
	_, callback = beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/link/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrLinkConflict {
		t.Fatalf("second link code = %q, want %q", code, oidcErrLinkConflict)
	}

	// 身份已绑定其他用户：拒绝。
	idp.setIdentity("sub-link", "other@example.com", true, "Other")
	other := mustCreateUser(t, st, "other", "other@example.com", true)
	_ = mustCreateTeam(t, st, other.ID, "team-other", store.TeamOrg)
	otherClient, _ := loginAs(t, srv, "other", testPassword)
	otherClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	_, callback = beginOIDC(t, idp, otherClient, srv.URL, "/v1/auth/oidc/link/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, otherClient, callback)); code != oidcErrLinkConflict {
		t.Fatalf("cross-user link code = %q, want %q", code, oidcErrLinkConflict)
	}

	// link start 必须登录。
	if resp := getNoRedirect(t, oidcTestClient(t), srv.URL+"/v1/auth/oidc/link/start"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous link start = %d, want 401", resp.StatusCode)
	}
	// Bearer 不在业务白名单：即便令牌有效也只返回 401（link 仅限 Cookie 会话）。
	bearerReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/auth/oidc/link/start", nil)
	bearerReq.Header.Set("Authorization", "Bearer not-a-cookie-session")
	bearerResp, err := oidcTestClient(t).Do(bearerReq)
	if err != nil {
		t.Fatal(err)
	}
	bearerResp.Body.Close()
	if bearerResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bearer link start = %d, want 401", bearerResp.StatusCode)
	}

	// 发起 link 后切换账号：state 绑定的用户与当前会话不一致 → invalid_state。
	idp.setIdentity("sub-switch", "switch@example.com", true, "Switch")
	switchUser := mustCreateUser(t, st, "switcher", "switcher@example.com", true)
	_ = mustCreateTeam(t, st, switchUser.ID, "team-switcher", store.TeamOrg)
	_, switchCallback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/link/start")
	switched, _ := loginAs(t, srv, "switcher", testPassword)
	client.Jar.SetCookies(mustParseURL(t, srv.URL), switched.Jar.Cookies(mustParseURL(t, srv.URL)))
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, switchCallback)); code != oidcErrInvalidState {
		t.Fatalf("account-switched link code = %q, want %q", code, oidcErrInvalidState)
	}
	if _, err := st.GetUserIdentity(t.Context(), idp.issuer(), "sub-switch"); err == nil {
		t.Fatal("account-switched link must not create an identity")
	}
}

func TestOIDCDisabledUser(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-off", "off@example.com", true, "Off")
	st := store.NewMem()
	u, _ := seedIdentityUser(t, st, idp, "offuser", "off@example.com", "sub-off")
	if err := st.SetUserDisabled(t.Context(), u.ID, true); err != nil {
		t.Fatal(err)
	}
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)
	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrDisabled {
		t.Fatalf("code = %q, want %q", code, oidcErrDisabled)
	}
}

func TestOIDCInvalidStateAndToken(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-bad", "bad@example.com", true, "Bad")
	st := store.NewMem()
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)

	// 缺少 state Cookie → invalid_state。
	client := oidcTestClient(t)
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client,
		srv.URL+"/v1/auth/oidc/callback?state=forged&code=x")); code != oidcErrInvalidState {
		t.Fatalf("missing cookie code = %q", code)
	}

	// Cookie 与 query state 不一致 → invalid_state。
	client = oidcTestClient(t)
	state, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	client.Jar.SetCookies(mustParseURL(t, srv.URL+"/v1/auth/oidc/callback"), []*http.Cookie{{
		Name: oidcStateCookieName, Value: "other-state", Path: oidcStateCookiePath,
	}})
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrInvalidState {
		t.Fatalf("state mismatch code = %q (state %q)", code, state)
	}

	// nonce 不匹配 → invalid_token。
	idp.mu.Lock()
	idp.overrideNonce = "wrong-nonce"
	idp.mu.Unlock()
	client = oidcTestClient(t)
	_, callback = beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrInvalidToken {
		t.Fatalf("nonce code = %q", code)
	}

	// 签名错误 → invalid_token。
	idp.mu.Lock()
	idp.overrideNonce = ""
	idp.badSignature = true
	idp.mu.Unlock()
	client = oidcTestClient(t)
	_, callback = beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrInvalidToken {
		t.Fatalf("signature code = %q", code)
	}

	// issuer 不匹配 → invalid_token。
	idp.mu.Lock()
	idp.badSignature = false
	idp.overrideIssuer = "https://evil.example.com"
	idp.mu.Unlock()
	client = oidcTestClient(t)
	_, callback = beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrInvalidToken {
		t.Fatalf("issuer code = %q", code)
	}
}

func TestOIDCTokenExchangeAndIDPError(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-tx", "tx@example.com", true, "TX")
	st := store.NewMem()
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)

	idp.mu.Lock()
	idp.tokenErr = true
	idp.mu.Unlock()
	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrTokenExchange {
		t.Fatalf("token exchange code = %q", code)
	}

	client = oidcTestClient(t)
	state, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	idpErrorURL := srv.URL + "/v1/auth/oidc/callback?state=" + url.QueryEscape(state) + "&error=access_denied"
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, idpErrorURL)); code != oidcErrIDP {
		t.Fatalf("idp error code = %q (callback %s)", code, callback)
	}
}

func TestOIDCDiscoveryFailure(t *testing.T) {
	idp := newMockIDP(t)
	idp.mu.Lock()
	idp.brokenDiscovery = true
	idp.mu.Unlock()
	srv := newOIDCTestServer(t, store.NewMem(), ModeSaaS, idp, nil)
	client := oidcTestClient(t)
	resp := getNoRedirect(t, client, srv.URL+"/v1/auth/oidc/start")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("start with broken discovery = %d, want 503", resp.StatusCode)
	}
}

func TestOIDCErrorRedirectIsLocal(t *testing.T) {
	// 攻击者控制的 state/code/error 参数不得影响跳转目标。
	idp := newMockIDP(t)
	srv := newOIDCTestServer(t, store.NewMem(), ModeSaaS, idp, nil)
	client := oidcTestClient(t)
	raw := srv.URL + "/v1/auth/oidc/callback?state=" + url.QueryEscape("//evil.example.com") +
		"&code=x&error=access_denied&redirect_uri=" + url.QueryEscape("https://evil.example.com")
	resp := getNoRedirect(t, client, raw)
	rawLoc := resp.Header.Get("Location")
	if !strings.HasPrefix(rawLoc, "/login?oidc_error="+oidcErrInvalidState) {
		t.Fatalf("unsafe redirect Location = %q", rawLoc)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	if loc.Path != "/login" || loc.Query().Get("oidc_error") != oidcErrInvalidState {
		t.Fatalf("unsafe redirect: %s", loc)
	}
}

func TestOIDCConfigValidation(t *testing.T) {
	if _, err := newOIDCRuntime(&OIDCConfig{Enabled: true}, ModeSaaS, false, nil); err == nil {
		t.Fatal("enabled OIDC without issuer must fail")
	}
	if _, err := newOIDCRuntime(&OIDCConfig{
		Enabled: true, Issuer: "https://idp", ClientID: "c", ClientSecret: "s",
		RedirectURL: "https://console/cb", DefaultRole: store.RoleOwner,
	}, ModeSaaS, false, nil); err == nil {
		t.Fatal("default_role=owner must fail")
	}
	yes := true
	o, err := newOIDCRuntime(&OIDCConfig{
		Enabled: true, Issuer: "https://idp", ClientID: "c", ClientSecret: "s",
		RedirectURL: "https://console/cb", AutoProvision: &yes,
	}, ModePrivate, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !o.autoProvision || o.defaultRole != store.RoleViewer || o.label == "" {
		t.Fatalf("runtime defaults = %+v", o)
	}
	if got := strings.Join(o.scopes, " "); got != "openid email profile" {
		t.Fatalf("scopes = %q", got)
	}
	o, err = newOIDCRuntime(&OIDCConfig{
		Enabled: true, Issuer: "https://idp", ClientID: "c", ClientSecret: "s",
		RedirectURL: "https://console/cb", Scopes: []string{"email"},
	}, ModeSaaS, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !o.autoProvision || strings.Join(o.scopes, " ") != "openid email" {
		t.Fatalf("saas default auto/scopes = %v %v", o.autoProvision, o.scopes)
	}
	// 未显式声明 email/openid 时自动补齐（登录依赖已验证邮箱）。
	o, err = newOIDCRuntime(&OIDCConfig{
		Enabled: true, Issuer: "https://idp", ClientID: "c", ClientSecret: "s",
		RedirectURL: "https://console/cb", Scopes: []string{"profile"},
	}, ModeSaaS, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(o.scopes, " "); got != "openid profile email" {
		t.Fatalf("scopes auto-add = %q, want openid profile email", got)
	}
	// 公网 http 拒绝；回环 http 允许（开发/测试）。
	if _, err := newOIDCRuntime(&OIDCConfig{
		Enabled: true, Issuer: "http://idp.example.com", ClientID: "c", ClientSecret: "s",
		RedirectURL: "https://console/cb",
	}, ModeSaaS, false, nil); err == nil {
		t.Fatal("public http issuer accepted")
	}
	if _, err := newOIDCRuntime(&OIDCConfig{
		Enabled: true, Issuer: "https://idp", ClientID: "c", ClientSecret: "s",
		RedirectURL: "http://console.example.com/v1/auth/oidc/callback",
	}, ModeSaaS, false, nil); err == nil {
		t.Fatal("public http redirect accepted")
	}
	if _, err := newOIDCRuntime(&OIDCConfig{
		Enabled: true, Issuer: "http://127.0.0.1:8080", ClientID: "c", ClientSecret: "s",
		RedirectURL: "http://localhost:8090/v1/auth/oidc/callback",
	}, ModeSaaS, false, nil); err != nil {
		t.Fatalf("loopback http rejected: %v", err)
	}
}

// TestOIDCCallbackDiscoveryFailure 验证回调阶段 IdP 不可达时返回 503（有已签发流程）。
func TestOIDCCallbackDiscoveryFailure(t *testing.T) {
	idp := newMockIDP(t)
	st := store.NewMem()
	a, err := newAuthState(AuthConfig{Mode: ModeSaaS, OIDC: &OIDCConfig{
		Enabled: true, Issuer: idp.issuer(), ClientID: mockIDPClientID,
		ClientSecret: mockIDPClientSecret, RedirectURL: "https://console.example.com/v1/auth/oidc/callback",
	}}, st, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	startReq := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/start", nil)
	startRR := httptest.NewRecorder()
	a.handleOIDCStart(startRR, startReq)
	loc, err := url.Parse(startRR.Header().Get("Location"))
	if err != nil || loc.Host == "" {
		t.Fatalf("start redirect = %q, %v", startRR.Header().Get("Location"), err)
	}
	var stateCookie *http.Cookie
	for _, c := range startRR.Result().Cookies() {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("state cookie missing")
	}
	// 清空 discovery 缓存并让 IdP 不可达，回调必须 503。
	a.oidc.providerMu.Lock()
	a.oidc.provider, a.oidc.verifier, a.oidc.oauth = nil, nil, nil
	a.oidc.providerMu.Unlock()
	idp.mu.Lock()
	idp.brokenDiscovery = true
	idp.mu.Unlock()

	cbReq := httptest.NewRequest(http.MethodGet,
		"/v1/auth/oidc/callback?state="+url.QueryEscape(loc.Query().Get("state"))+"&code="+mockIDPCode, nil)
	cbReq.AddCookie(stateCookie)
	cbRR := httptest.NewRecorder()
	a.handleOIDCCallback(cbRR, cbReq)
	if cbRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("callback with broken discovery = %d, want 503", cbRR.Code)
	}
}

// —— T3 审查回归：禁用守卫 / 限流 / 容量 / 状态单次 / 审计 ——

func TestOIDCLinkStartDisabled(t *testing.T) {
	st := store.NewMem()
	u := mustCreateUser(t, st, "oidc-off", "oidc-off@example.com", true)
	_ = mustCreateTeam(t, st, u.ID, "team-oidc-off", store.TeamOrg)
	srv := newTestServer(t, st, AuthConfig{Mode: ModeSaaS})
	client, _ := loginAs(t, srv, "oidc-off", testPassword)
	resp := getNoRedirect(t, client, srv.URL+"/v1/auth/oidc/link/start")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled oidc link start = %d, want 404", resp.StatusCode)
	}
}

// newOIDCDirectState 构造可直接调用 handler 的 authState（回环 http redirect）。
func newOIDCDirectState(t *testing.T, idp *mockIDP, mode DeploymentMode) *authState {
	t.Helper()
	return newOIDCDirectStateWithFlows(t, idp, mode, nil)
}

// newOIDCDirectStateWithFlows 允许注入 OIDC flow 存储（共享/可控时钟测试）。
func newOIDCDirectStateWithFlows(t *testing.T, idp *mockIDP, mode DeploymentMode, flows sharedstate.FlowStore) *authState {
	t.Helper()
	a, err := newAuthState(AuthConfig{Mode: mode, FlowStore: flows, OIDC: &OIDCConfig{
		Enabled:      true,
		Issuer:       idp.issuer(),
		ClientID:     mockIDPClientID,
		ClientSecret: mockIDPClientSecret,
		RedirectURL:  "http://127.0.0.1:8090/v1/auth/oidc/callback",
	}}, store.NewMem(), discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// directOIDCStart 调用 handleOIDCStart 并提取 state Cookie；同时把授权请求参数
// （nonce/PKCE challenge）回填到 mock IdP（handler 测试不经过 authorize 端点）。
func directOIDCStart(t *testing.T, a *authState, idp *mockIDP) (*url.URL, *http.Cookie) {
	t.Helper()
	rr := httptest.NewRecorder()
	a.handleOIDCStart(rr, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/start", nil))
	if rr.Code != http.StatusFound {
		t.Fatalf("oidc start = %d, want 302", rr.Code)
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil || loc.Host == "" {
		t.Fatalf("start Location = %q, %v", rr.Header().Get("Location"), err)
	}
	idp.mu.Lock()
	idp.nonce = loc.Query().Get("nonce")
	idp.challenge = loc.Query().Get("code_challenge")
	idp.mu.Unlock()
	var stateCookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == oidcStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("state cookie missing")
	}
	return loc, stateCookie
}

func directOIDCCallback(a *authState, loc *url.URL, cookie *http.Cookie) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/callback?state="+
		url.QueryEscape(loc.Query().Get("state"))+"&code="+mockIDPCode, nil)
	req.AddCookie(cookie)
	a.handleOIDCCallback(rr, req)
	return rr
}

func TestOIDCStateSingleUseAndExpiry(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-replay", "replay@example.com", true, "Replay")
	now := time.Now()
	current := now
	flows := sharedstate.NewMemoryFlowStoreWithClock(func() time.Time { return current })
	a := newOIDCDirectStateWithFlows(t, idp, ModeSaaS, flows)

	loc, cookie := directOIDCStart(t, a, idp)
	if rr := directOIDCCallback(a, loc, cookie); rr.Code != http.StatusFound || rr.Header().Get("Location") != "/" {
		t.Fatalf("first callback = %d %q, want 302 /", rr.Code, rr.Header().Get("Location"))
	}
	if idp.tokenCalls != 1 {
		t.Fatalf("token calls = %d, want 1", idp.tokenCalls)
	}
	// 重放同一 state（连同原始 Cookie）：state 已被单次消费 → invalid_state。
	rr := directOIDCCallback(a, loc, cookie)
	if got := rr.Header().Get("Location"); !strings.HasPrefix(got, "/login?oidc_error="+oidcErrInvalidState) {
		t.Fatalf("replay redirect = %q, want invalid_state", got)
	}
	if idp.tokenCalls != 1 {
		t.Fatalf("replay re-exchanged token: calls = %d", idp.tokenCalls)
	}

	// 过期流程：推进注入时钟超过 10m TTL → Take 返回 nil，且不再交换令牌。
	loc2, cookie2 := directOIDCStart(t, a, idp)
	current = now.Add(oidcFlowTTL + time.Minute)
	rr = directOIDCCallback(a, loc2, cookie2)
	if got := rr.Header().Get("Location"); !strings.HasPrefix(got, "/login?oidc_error="+oidcErrInvalidState) {
		t.Fatalf("expired flow redirect = %q, want invalid_state", got)
	}
	if idp.tokenCalls != 1 {
		t.Fatalf("expired flow re-exchanged token: calls = %d", idp.tokenCalls)
	}
}

func TestOIDCFlowCapRejectsInsteadOfEvicting(t *testing.T) {
	idp := newMockIDP(t)
	now := time.Now()
	current := now
	flows := sharedstate.NewMemoryFlowStoreWithClock(func() time.Time { return current })
	a := newOIDCDirectStateWithFlows(t, idp, ModeSaaS, flows)
	ctx := context.Background()
	for i := 0; i < maxOIDCFlows; i++ {
		state := fmt.Sprintf("live-%d", i)
		if _, err := flows.Put(ctx, state, sharedstate.OIDCFlow{
			Mode: oidcFlowModeLogin, ExpiresAt: now.Add(time.Minute),
		}, maxOIDCFlows, time.Minute); err != nil {
			t.Fatal(err)
		}
	}

	rr := httptest.NewRecorder()
	a.handleOIDCStart(rr, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/start", nil))
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("start with full flow table = %d, want 429", rr.Code)
	}
	var body map[string]string
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if body["error"] != "too_many_flows" {
		t.Fatalf("error = %q, want too_many_flows", body["error"])
	}
	// 拒绝新流程时不得淘汰仍有效的流程：live-0 仍可消费。
	if f, err := flows.Take(ctx, "live-0"); err != nil || f == nil {
		t.Fatalf("live flow evicted: %v %v", f, err)
	}

	// 过期流程在下次插入前被清理，随后接受新流程（仍不超上限）。
	current = now.Add(2 * time.Minute)
	rr = httptest.NewRecorder()
	a.handleOIDCStart(rr, httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/start", nil))
	if rr.Code != http.StatusFound {
		t.Fatalf("start after expiry sweep = %d, want 302", rr.Code)
	}
	remaining, err := flows.HasCapacity(ctx, maxOIDCFlows)
	if err != nil || !remaining {
		t.Fatalf("flow store should have capacity after sweep: %v %v", remaining, err)
	}
}

func TestOIDCStartRateLimit(t *testing.T) {
	idp := newMockIDP(t)
	srv := newOIDCTestServer(t, store.NewMem(), ModeSaaS, idp, nil)
	client := oidcTestClient(t)
	for i := 0; i < oidcStartRateLimit; i++ {
		if resp := getNoRedirect(t, client, srv.URL+"/v1/auth/oidc/start"); resp.StatusCode != http.StatusFound {
			t.Fatalf("start %d = %d, want 302", i+1, resp.StatusCode)
		}
	}
	resp := getNoRedirect(t, client, srv.URL+"/v1/auth/oidc/start")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("start over limit = %d, want 429", resp.StatusCode)
	}
	// 回调使用独立桶，不受 start 限流影响（无匹配 state → invalid_state 跳转）。
	cb := getNoRedirect(t, client, srv.URL+"/v1/auth/oidc/callback?state=forged&code=x")
	if cb.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d, want 302 (independent bucket)", cb.StatusCode)
	}
}

func TestOIDCTokenAudienceAndExpiry(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-aud", "aud@example.com", true, "Aud")
	srv := newOIDCTestServer(t, store.NewMem(), ModeSaaS, idp, nil)

	idp.mu.Lock()
	idp.overrideAud = "other-client"
	idp.mu.Unlock()
	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrInvalidToken {
		t.Fatalf("audience mismatch code = %q, want %q", code, oidcErrInvalidToken)
	}

	idp.mu.Lock()
	idp.overrideAud = ""
	idp.expiredToken = true
	idp.mu.Unlock()
	client = oidcTestClient(t)
	_, callback = beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrInvalidToken {
		t.Fatalf("expired token code = %q, want %q", code, oidcErrInvalidToken)
	}
}

func TestOIDCPrivateAutoProvisionTeamCount(t *testing.T) {
	yes := true
	for _, tc := range []struct {
		name  string
		teams int
	}{
		{"zero", 0},
		{"two", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp := newMockIDP(t)
			idp.setIdentity("sub-multi-"+tc.name, "multi-"+tc.name+"@example.com", true, "M")
			st := store.NewMem()
			admin := mustCreateUser(t, st, "admin-"+tc.name, "admin-"+tc.name+"@example.com", true)
			for i := 0; i < tc.teams; i++ {
				_ = mustCreateTeam(t, st, admin.ID, fmt.Sprintf("team-%s-%d", tc.name, i), store.TeamOrg)
			}
			srv := newOIDCTestServer(t, st, ModePrivate, idp, func(c *OIDCConfig) {
				c.AutoProvision = &yes
			})
			client := oidcTestClient(t)
			_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
			if code := oidcErrorFromLocation(t, getNoRedirect(t, client, callback)); code != oidcErrInternal {
				t.Fatalf("teams=%d code = %q, want %q", tc.teams, code, oidcErrInternal)
			}
			if _, err := st.GetUserByUsernameOrEmail(t.Context(), "multi-"+tc.name+"@example.com"); err == nil {
				t.Fatal("auto-provision must not create a user without exactly one team")
			}
		})
	}
}

// auditCapture 捕获审计事件（包裹真实 store）。
type auditCapture struct {
	store.Store
	mu     sync.Mutex
	events []store.AuditEvent
}

func (c *auditCapture) AppendAudit(_ context.Context, ev store.AuditEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
	return nil
}

func (c *auditCapture) find(action string) (store.AuditEvent, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ev := range c.events {
		if ev.Action == action {
			return ev, true
		}
	}
	return store.AuditEvent{}, false
}

func TestOIDCAutoProvisionAudit(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-audit", "audit-provision@example.com", true, "Audit Provision")
	capture := &auditCapture{Store: store.NewMem()}
	srv := newOIDCTestServer(t, capture, ModeSaaS, idp, nil)
	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	resp := getNoRedirect(t, client, callback)
	if loc, _ := resp.Location(); resp.StatusCode != http.StatusFound || loc == nil || loc.Path != "/" {
		t.Fatalf("auto-provision callback = %d %v", resp.StatusCode, loc)
	}
	u, err := capture.GetUserByUsernameOrEmail(t.Context(), "audit-provision@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ev, ok := capture.find("oidc.provision")
	if !ok {
		t.Fatal("missing oidc.provision audit event")
	}
	if ev.ActorUserID != u.ID || ev.Actor != u.Username || ev.TeamID != 0 || ev.Target != "user:"+fmt.Sprint(u.ID) {
		t.Fatalf("provision audit = %+v", ev)
	}
	if ev.Detail["issuer"] != idp.issuer() || ev.Detail["subject"] != "sub-audit" {
		t.Fatalf("provision audit detail = %v", ev.Detail)
	}
	for _, k := range []string{"token", "access_token", "id_token", "code"} {
		if _, ok := ev.Detail[k]; ok {
			t.Fatalf("provision audit leaked %q: %v", k, ev.Detail)
		}
	}
}

// TestOIDCLoginPlatformAdminOnlySuspendedTeam 平台管理员 OIDC 身份的唯一团队
// 被停用后仍可登录，获得 platform-only 会话（active_team=null）。
func TestOIDCLoginPlatformAdminOnlySuspendedTeam(t *testing.T) {
	idp := newMockIDP(t)
	idp.setIdentity("sub-plat", "plat@example.com", true, "Plat")
	st := store.NewMem()
	u, team := seedIdentityUser(t, st, idp, "plat", "plat@example.com", "sub-plat")
	if err := st.AddPlatformAdmin(t.Context(), u.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTeamSuspended(t.Context(), team.ID, true, "abuse", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	srv := newOIDCTestServer(t, st, ModeSaaS, idp, nil)

	client := oidcTestClient(t)
	_, callback := beginOIDC(t, idp, client, srv.URL, "/v1/auth/oidc/start")
	resp := getNoRedirect(t, client, callback)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d, want 302", resp.StatusCode)
	}
	if loc, _ := resp.Location(); loc == nil || loc.Path != "/" {
		t.Fatalf("callback redirect = %v, want / (platform-only login must succeed)", loc)
	}
	code, body := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK || body["active_team"] != nil {
		t.Fatalf("me after oidc platform-only login = %d %v", code, body)
	}
	if teams, _ := body["teams"].([]any); len(teams) != 1 {
		t.Fatalf("platform-only oidc teams = %v", body["teams"])
	}
}
