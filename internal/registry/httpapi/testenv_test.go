package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

const testPassword = "password123"

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func hashTestPassword(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

// mustCreateUser 创建已启用用户；verified 控制 email_verified。
func mustCreateUser(t *testing.T, st store.Store, username, email string, verified bool) store.User {
	t.Helper()
	id, err := st.CreateUser(context.Background(), store.User{
		Username:      username,
		Email:         email,
		PasswordHash:  hashTestPassword(t, testPassword),
		EmailVerified: verified,
	})
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	u, err := st.GetUserByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustCreateTeam(t *testing.T, st store.Store, ownerID uint64, slug string, kind store.TeamKind) store.Team {
	t.Helper()
	id, err := st.CreateTeamWithOwner(context.Background(), store.Team{
		Slug: slug, Name: slug, Kind: kind,
	}, ownerID)
	if err != nil {
		t.Fatalf("create team %s: %v", slug, err)
	}
	team, err := st.GetTeam(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return team
}

// seedOwnerStore 返回一个 Mem store + 已验证 owner（admin@example.com）+ org 团队。
func seedOwnerStore(t *testing.T) (*store.Mem, store.User, store.Team) {
	t.Helper()
	st := store.NewMem()
	u := mustCreateUser(t, st, "admin", "admin@example.com", true)
	team := mustCreateTeam(t, st, u.ID, "team-admin", store.TeamOrg)
	return st, u, team
}

func newTestServer(t *testing.T, st store.Store, auth AuthConfig) *httptest.Server {
	t.Helper()
	h, err := Handler(Options{
		Store:  st,
		Log:    discardLogger(),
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

// loginAs 执行 /v1/auth/local/login 并返回带 Cookie 的客户端。
func loginAs(t *testing.T, srv *httptest.Server, login, password string) (*http.Client, map[string]any) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	code, body := doJSON(t, client, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":`+quote(login)+`,"password":`+quote(password)+`}`)
	if code != http.StatusOK {
		t.Fatalf("login %s = %d %v", login, code, body)
	}
	return client, body
}

// authedEnv 是大多数业务端点测试的起点：已验证 owner + 单团队 + 已登录客户端。
type authedEnv struct {
	st     *store.Mem
	user   store.User
	team   store.Team
	srv    *httptest.Server
	client *http.Client
}

func newAuthedEnv(t *testing.T, mode DeploymentMode) *authedEnv {
	t.Helper()
	return newAuthedEnvWithAuth(t, AuthConfig{Mode: mode})
}

// newAuthedEnvWithAuth 允许测试覆盖 AuthConfig（如共享 step-up 密钥）。
func newAuthedEnvWithAuth(t *testing.T, cfg AuthConfig) *authedEnv {
	t.Helper()
	st, u, team := seedOwnerStore(t)
	srv := newTestServer(t, st, cfg)
	client, _ := loginAs(t, srv, "admin", testPassword)
	return &authedEnv{st: st, user: u, team: team, srv: srv, client: client}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func itoa(v uint64) string { return strconv.FormatUint(v, 10) }

func newJarClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func reqWithCookie(token string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	return r
}

func doJSON(t *testing.T, client *http.Client, method, url, body string) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	// 模拟同源浏览器请求：认证后的写操作要求 Origin/Referer（CSRF 防护）。
	req.Header.Set("Origin", req.URL.Scheme+"://"+req.URL.Host)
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

// —— 邮件捕获（signup/verify 测试）——

type sentMail struct {
	To, Subject, Body string
}

type mailCapture struct {
	mu   sync.Mutex
	msgs []sentMail
}

func (m *mailCapture) send(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, sentMail{To: to, Subject: subject, Body: body})
	return nil
}

func (m *mailCapture) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.msgs)
}

func (m *mailCapture) lastToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.msgs) == 0 {
		return ""
	}
	body := m.msgs[len(m.msgs)-1].Body
	i := strings.Index(body, "/verify#")
	if i < 0 {
		return ""
	}
	rest := body[i+len("/verify#"):]
	if j := strings.IndexAny(rest, "\r\n \t"); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.Index(rest, "token="); j >= 0 {
		rest = rest[j+len("token="):]
	}
	return rest
}

func (m *mailCapture) lastTo() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.msgs) == 0 {
		return ""
	}
	return m.msgs[len(m.msgs)-1].To
}
