package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/vnet"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestAuthLoginFlow(t *testing.T) {
	st := store.NewMem()
	srv := newTestServer(t, st, AuthConfig{User: "admin", Password: "s3cret"})

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	base, _ := url.Parse(srv.URL)

	get := func(path string) int {
		t.Helper()
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	login := func(body string) (*http.Response, map[string]any) {
		t.Helper()
		resp, err := client.Post(srv.URL+"/v1/login", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp, m
	}

	// healthz 豁免；保护端点未登录 401
	if code := get("/v1/healthz"); code != http.StatusOK {
		t.Fatalf("healthz = %d", code)
	}
	if code := get("/v1/networks"); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated networks = %d, want 401", code)
	}

	// 错误密码 / 错误用户名 401
	if resp, _ := login(`{"username":"admin","password":"wrong"}`); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad password = %d, want 401", resp.StatusCode)
	}
	if resp, _ := login(`{"username":"root","password":"s3cret"}`); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad username = %d, want 401", resp.StatusCode)
	}

	// 正确登录：200 + Cookie 属性（HttpOnly / Lax / Path / TTL）
	resp, body := login(`{"username":"admin","password":"s3cret"}`)
	if resp.StatusCode != http.StatusOK || body["user"] != "admin" {
		t.Fatalf("login = %d %v", resp.StatusCode, body)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %+v", cookies)
	}
	c := cookies[0]
	if c.Name != sessionCookieName || len(c.Value) != 64 {
		t.Fatalf("cookie identity = %+v", c)
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != int(sessionTTL/time.Second) {
		t.Fatalf("cookie attributes = %+v", c)
	}
	if got := jar.Cookies(base); len(got) != 1 {
		t.Fatalf("jar cookies = %+v", got)
	}

	// 带会话访问保护端点
	if code := get("/v1/networks"); code != http.StatusOK {
		t.Fatalf("authed networks = %d, want 200", code)
	}

	// 登出后会话失效
	lresp, err := client.Post(srv.URL+"/v1/logout", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	lresp.Body.Close()
	if lresp.StatusCode != http.StatusOK {
		t.Fatalf("logout = %d", lresp.StatusCode)
	}
	if code := get("/v1/networks"); code != http.StatusUnauthorized {
		t.Fatalf("after logout = %d, want 401", code)
	}
}

func TestAuthPasswordHashConfig(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("hunter2"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, store.NewMem(), AuthConfig{PasswordHash: string(hash)})

	resp, err := http.Post(srv.URL+"/v1/login", "application/json",
		strings.NewReader(`{"username":"admin","password":"hunter2"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login with hash config = %d, want 200", resp.StatusCode)
	}
}

func TestAuthInvalidHashConfig(t *testing.T) {
	pool, err := vnet.ParsePool("10.240.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Handler(store.NewMem(), pool, discardLogger(), AuthConfig{PasswordHash: "not-a-bcrypt-hash"}); err == nil {
		t.Fatal("want error for invalid admin_password_hash")
	}
}

func TestAuthDisabled(t *testing.T) {
	srv := newTestServer(t, store.NewMem(), AuthConfig{})
	resp, err := http.Get(srv.URL + "/v1/networks")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth disabled networks = %d, want 200", resp.StatusCode)
	}
}

func TestLoginFailureDelay(t *testing.T) {
	a, err := newAuthState(AuthConfig{Password: "x"}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	ip := "192.0.2.1"
	if d := a.failureDelay(ip); d != 0 {
		t.Fatalf("initial delay = %v, want 0", d)
	}
	a.recordFailure(ip)
	if d := a.failureDelay(ip); d != loginDelayStep {
		t.Fatalf("delay after 1 failure = %v, want %v", d, loginDelayStep)
	}
	a.recordFailure(ip)
	if d := a.failureDelay(ip); d != 2*loginDelayStep {
		t.Fatalf("delay after 2 failures = %v, want %v", d, 2*loginDelayStep)
	}
	for i := 0; i < 20; i++ {
		a.recordFailure(ip)
	}
	if d := a.failureDelay(ip); d != maxLoginDelay {
		t.Fatalf("delay cap = %v, want %v", d, maxLoginDelay)
	}
	a.resetFailures(ip)
	if d := a.failureDelay(ip); d != 0 {
		t.Fatalf("delay after reset = %v, want 0", d)
	}
}
