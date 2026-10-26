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
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/store"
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

// mustCreateUser 创建用户（默认启用、无强制改密）。role 为空时使用 user。
func mustCreateUser(t *testing.T, st store.Store, username, role string) store.User {
	t.Helper()
	if role == "" {
		role = store.UserRoleUser
	}
	id, err := st.CreateUser(context.Background(), store.User{
		Username:     username,
		PasswordHash: hashTestPassword(t, testPassword),
		Role:         role,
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

// mustCreateUserFull 允许指定密码与 must_change_password。
func mustCreateUserFull(t *testing.T, st store.Store, username, role, password string, mustChange bool) store.User {
	t.Helper()
	id, err := st.CreateUser(context.Background(), store.User{
		Username:           username,
		PasswordHash:       hashTestPassword(t, password),
		Role:               role,
		MustChangePassword: mustChange,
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

// seedAdminStore 返回一个 Mem store + 全局管理员账号。
func seedAdminStore(t *testing.T) (*store.Mem, store.User) {
	t.Helper()
	st := store.NewMem()
	u := mustCreateUser(t, st, "admin", store.UserRoleAdmin)
	return st, u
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
	return newHTTPTestServer(t, h)
}

func newHTTPTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// loginAs 执行 /v1/auth/local/login 并返回带 Cookie 的客户端。
func loginAs(t *testing.T, srv *httptest.Server, username, password string) (*http.Client, map[string]any) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	code, body := doJSON(t, client, http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"username":`+quote(username)+`,"password":`+quote(password)+`}`)
	if code != http.StatusOK {
		t.Fatalf("login %s = %d %v", username, code, body)
	}
	return client, body
}

// authedEnv 是大多数业务端点测试的起点：管理员 + 已登录客户端。
type authedEnv struct {
	st     *store.Mem
	user   store.User
	srv    *httptest.Server
	client *http.Client
}

func newAuthedEnv(t *testing.T) *authedEnv {
	t.Helper()
	return newAuthedEnvWithAuth(t, AuthConfig{})
}

func newAuthedEnvWithAuth(t *testing.T, cfg AuthConfig) *authedEnv {
	t.Helper()
	st, u := seedAdminStore(t)
	srv := newTestServer(t, st, cfg)
	client, _ := loginAs(t, srv, "admin", testPassword)
	return &authedEnv{st: st, user: u, srv: srv, client: client}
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

// doJSON 发起 JSON 请求并模拟同源浏览器（Origin 头）。
func doJSON(t *testing.T, client *http.Client, method, url, body string) (int, map[string]any) {
	t.Helper()
	req := newJSONRequest(t, method, url, body)
	req.Header.Set("Origin", req.URL.Scheme+"://"+req.URL.Host)
	return doReq(t, client, req)
}

// doJSONNoOrigin 发起不带 Origin/Referer 的写请求（CSRF 负向测试）。
func doJSONNoOrigin(t *testing.T, client *http.Client, method, url, body string) (int, map[string]any) {
	t.Helper()
	return doReq(t, client, newJSONRequest(t, method, url, body))
}

func newJSONRequest(t *testing.T, method, url, body string) *http.Request {
	t.Helper()
	var rd io.Reader = http.NoBody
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
	return req
}

func doReq(t *testing.T, client *http.Client, req *http.Request) (int, map[string]any) {
	t.Helper()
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

// createNetworkFor 直接在 store 中建网（绕过 HTTP），返回网络记录。
func createNetworkFor(t *testing.T, st store.Store, ownerID uint64, id string) store.Network {
	t.Helper()
	ctx := context.Background()
	if err := st.CreateNetwork(ctx, store.Network{ID: id, Name: id, OwnerUserID: ownerID}); err != nil {
		t.Fatalf("create network %s: %v", id, err)
	}
	n, err := st.GetNetworkByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// addNetworkMemberFor 直接在 store 中添加只读成员。
func addNetworkMemberFor(t *testing.T, st store.Store, netUID, userID, addedBy uint64) {
	t.Helper()
	if err := st.AddNetworkMember(context.Background(), netUID, userID, addedBy); err != nil {
		t.Fatalf("add member: %v", err)
	}
}
