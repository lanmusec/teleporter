package httpapi

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/alicebob/miniredis/v2"

	"github.com/lanmusec/teleporter/center/internal/sharedstate"
	"github.com/lanmusec/teleporter/center/internal/store"
)

// newRedisAuthConfig returns a miniredis instance and the redis session backend config.
func newRedisAuthConfig(t *testing.T) (*miniredis.Miniredis, AuthConfig) {
	t.Helper()
	mr := miniredis.RunT(t)
	return mr, AuthConfig{
		SessionBackend: SessionBackendRedis,
		Redis:          sharedstate.RedisConfig{Addr: mr.Addr()},
	}
}

// copyCookies copies from's Cookies for fromURL into to for toURL (cross-instance
// HA tests carry sessions explicitly instead of relying on jar port handling).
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

func TestAuthConfigValidation(t *testing.T) {
	st := store.NewMem()
	if _, err := newAuthState(AuthConfig{SessionBackend: "bogus"}, st, discardLogger()); err == nil {
		t.Fatal("unknown session backend accepted")
	}
	if _, err := newAuthState(AuthConfig{SessionBackend: SessionBackendRedis}, st, discardLogger()); err == nil {
		t.Fatal("redis backend without addr accepted")
	}
	if _, err := newAuthState(AuthConfig{}, st, discardLogger()); err != nil {
		t.Fatalf("memory backend rejected: %v", err)
	}
	if _, err := newAuthState(AuthConfig{SessionBackend: SessionBackendRedis}, st, nil); err == nil {
		t.Fatal("nil store accepted")
	}
}

// TestSharedSessionAndRevocation covers two instances sharing Redis: A's login
// Cookie works on B; after A's password change revokes other sessions, B gets 401
// immediately; A's rotated new session also works on B.
func TestSharedSessionAndRevocation(t *testing.T) {
	st, admin := seedAdminStore(t)
	_, cfg := newRedisAuthConfig(t)
	srvA := newTestServer(t, st, cfg)
	srvB := newTestServer(t, st, cfg)

	jarA, _ := loginAs(t, srvA, admin.Username, testPassword)
	clientB := newJarClient(t)
	copyCookies(t, jarA, srvA.URL, clientB, srvB.URL)
	if code, body := doJSON(t, clientB, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("session from A on B = %d %v", code, body)
	}

	code, body := doJSON(t, jarA, http.MethodPut, srvA.URL+"/v1/auth/password",
		`{"old_password":`+quote(testPassword)+`,"new_password":"newpassword123"}`)
	if code != http.StatusOK {
		t.Fatalf("change password = %d %v", code, body)
	}
	if code, _ := doJSON(t, clientB, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("revoked session on B = %d, want 401", code)
	}
	// The rotated new session is valid across instances.
	clientB2 := newJarClient(t)
	copyCookies(t, jarA, srvA.URL, clientB2, srvB.URL)
	if code, body := doJSON(t, clientB2, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("rotated session on B = %d %v", code, body)
	}
}

// TestCrossInstanceDisableRevokes verifies that account disabling (DeleteByUser) takes effect across instances immediately.
func TestCrossInstanceDisableRevokes(t *testing.T) {
	st, admin := seedAdminStore(t)
	member := mustCreateUser(t, st, "member", store.UserRoleUser)
	_, cfg := newRedisAuthConfig(t)
	srvA := newTestServer(t, st, cfg)
	srvB := newTestServer(t, st, cfg)
	adminClient, _ := loginAs(t, srvA, admin.Username, testPassword)
	memberClient, _ := loginAs(t, srvB, member.Username, testPassword)
	if code, _ := doJSON(t, memberClient, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("member me = %d", code)
	}
	code, body := doJSON(t, adminClient, http.MethodPut,
		srvA.URL+"/v1/users/"+itoa(member.ID)+"/disabled", `{"disabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("disable member = %d %v", code, body)
	}
	if code, _ := doJSON(t, memberClient, http.MethodGet, srvB.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("disabled member on B = %d, want 401", code)
	}
}

// TestRedisDownFailClosed verifies authentication fails closed (503) when Redis
// is unavailable and never falls back to in-process state.
func TestRedisDownFailClosed(t *testing.T) {
	st, admin := seedAdminStore(t)
	mr, cfg := newRedisAuthConfig(t)
	srv := newTestServer(t, st, cfg)
	client, _ := loginAs(t, srv, admin.Username, testPassword)
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("me before redis down = %d", code)
	}
	mr.Close()
	code, body := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", "")
	if code != http.StatusServiceUnavailable || body["error"] != "storage_unavailable" {
		t.Fatalf("me with redis down = %d %v, want 503 storage_unavailable", code, body)
	}
	code, body = doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"username":"admin","password":`+quote(testPassword)+`}`)
	if code != http.StatusServiceUnavailable || body["error"] != "storage_unavailable" {
		t.Fatalf("login with redis down = %d %v, want 503 storage_unavailable", code, body)
	}
}
