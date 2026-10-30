package httpapi

import (
	"net/http"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func TestLoginSessionAndMe(t *testing.T) {
	st, admin := seedAdminStore(t)
	srv := newTestServer(t, st, AuthConfig{})

	client, body := loginAs(t, srv, admin.Username, testPassword)
	user, ok := body["user"].(map[string]any)
	if !ok {
		t.Fatalf("login body = %v", body)
	}
	if user["username"] != "admin" || user["role"] != store.UserRoleAdmin || user["id"] == nil {
		t.Fatalf("login user = %v", user)
	}
	if _, ok := body["teams"]; ok {
		t.Fatalf("login must not return teams: %v", body)
	}
	if _, ok := body["active_team"]; ok {
		t.Fatalf("login must not return active_team: %v", body)
	}

	code, me := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", "")
	if code != http.StatusOK {
		t.Fatalf("me = %d %v", code, me)
	}
	mu := me["user"].(map[string]any)
	if mu["username"] != "admin" || mu["role"] != store.UserRoleAdmin {
		t.Fatalf("me user = %v", mu)
	}
	if _, ok := mu["must_change_password"]; !ok {
		t.Fatalf("me missing must_change_password: %v", mu)
	}
	if _, ok := mu["email"]; ok {
		t.Fatalf("me must not expose email: %v", mu)
	}

	code, _ = doJSON(t, client, http.MethodPost, srv.URL+"/v1/logout", "")
	if code != http.StatusOK {
		t.Fatalf("logout = %d", code)
	}
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("me after logout = %d, want 401", code)
	}
	// Public logout without a Cookie is idempotent.
	if code, _ := doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/logout", ""); code != http.StatusOK {
		t.Fatalf("anonymous logout = %d", code)
	}
}

func TestLoginFailuresAndDisabled(t *testing.T) {
	st, _ := seedAdminStore(t)
	disabled := mustCreateUser(t, st, "disabled-user", store.UserRoleUser)
	if err := st.SetUserDisabled(t.Context(), disabled.ID, true); err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, st, AuthConfig{})

	// Legacy login fields are no longer accepted.
	code, body := doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"email_or_username":"admin","password":`+quote(testPassword)+`}`)
	if code != http.StatusUnauthorized || body["error"] != "invalid_credentials" {
		t.Fatalf("legacy login = %d %v", code, body)
	}
	// Wrong password.
	code, body = doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"username":"admin","password":"wrong-password"}`)
	if code != http.StatusUnauthorized || body["error"] != "invalid_credentials" {
		t.Fatalf("wrong password = %d %v", code, body)
	}
	// A disabled account is rejected even with the correct password.
	code, body = doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"username":"disabled-user","password":`+quote(testPassword)+`}`)
	if code != http.StatusUnauthorized || body["error"] != "account_disabled" {
		t.Fatalf("disabled login = %d %v", code, body)
	}
	// A nonexistent account gets the same generic response as a wrong password.
	code, body = doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"username":"nobody","password":"whatever123"}`)
	if code != http.StatusUnauthorized || body["error"] != "invalid_credentials" {
		t.Fatalf("unknown login = %d %v", code, body)
	}
}

func TestMustChangePasswordRestriction(t *testing.T) {
	st, _ := seedAdminStore(t)
	u := mustCreateUserFull(t, st, "newbie", store.UserRoleUser, "initialpass1", true)
	srv := newTestServer(t, st, AuthConfig{})
	client, body := loginAs(t, srv, u.Username, "initialpass1")
	if body["user"].(map[string]any)["must_change_password"] != true {
		t.Fatalf("must_change_password = %v", body)
	}

	// Restricted session: me is available; business/admin endpoints return 403.
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("me = %d", code)
	}
	code, body := doJSON(t, client, http.MethodGet, srv.URL+"/v1/networks", "")
	if code != http.StatusForbidden || body["error"] != "password_change_required" {
		t.Fatalf("networks while restricted = %d %v", code, body)
	}
	code, body = doJSON(t, client, http.MethodPost, srv.URL+"/v1/networks", `{"id":"x","name":"x"}`)
	if code != http.StatusForbidden || body["error"] != "password_change_required" {
		t.Fatalf("create while restricted = %d %v", code, body)
	}

	// The restriction is lifted after changing the password.
	code, body = doJSON(t, client, http.MethodPut, srv.URL+"/v1/auth/password",
		`{"old_password":"initialpass1","new_password":"changedpass1"}`)
	if code != http.StatusOK {
		t.Fatalf("change password = %d %v", code, body)
	}
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("networks after password change = %d", code)
	}
	if code, _ := doJSON(t, client, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("me after password change = %d", code)
	}
	// The old password no longer works; the new one can log in.
	if code, _ := doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"username":"newbie","password":"initialpass1"}`); code != http.StatusUnauthorized {
		t.Fatalf("old password login = %d, want 401", code)
	}
	if code, _ := doJSON(t, newJarClient(t), http.MethodPost, srv.URL+"/v1/auth/local/login",
		`{"username":"newbie","password":"changedpass1"}`); code != http.StatusOK {
		t.Fatalf("new password login = %d", code)
	}
}

func TestCookieOnlyAuthAndRemovedRoutes(t *testing.T) {
	env := newAuthedEnv(t)

	// Bearer only (no Cookie) → 401: Authorization is ignored entirely.
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/v1/networks", nil)
	req.Header.Set("Authorization", "Bearer some-api-token")
	code, _ := doReq(t, newJarClient(t), req)
	if code != http.StatusUnauthorized {
		t.Fatalf("bearer-only = %d, want 401", code)
	}
	// With a session Cookie present, the Authorization header does not affect authentication.
	req, _ = http.NewRequest(http.MethodGet, env.srv.URL+"/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer garbage")
	code, _ = doReq(t, env.client, req)
	if code != http.StatusOK {
		t.Fatalf("cookie with bearer header = %d, want 200", code)
	}

	removed := []struct{ method, path string }{
		{http.MethodGet, "/v1/auth/methods"},
		{http.MethodPost, "/v1/auth/signup"},
		{http.MethodPost, "/v1/auth/verify-email"},
		{http.MethodPost, "/v1/auth/verify-email/resend"},
		{http.MethodGet, "/v1/auth/oidc/start"},
		{http.MethodGet, "/v1/auth/oidc/callback"},
		{http.MethodPost, "/v1/auth/switch-team"},
		{http.MethodPost, "/v1/auth/accept-invite"},
		{http.MethodPost, "/v1/auth/password/forgot"},
		{http.MethodPost, "/v1/auth/password/reset"},
		{http.MethodGet, "/v1/auth/totp"},
		{http.MethodGet, "/v1/teams/1/audit"},
		{http.MethodGet, "/v1/platform/teams"},
		{http.MethodGet, "/v1/api-tokens"},
		{http.MethodGet, "/v1/user/tokens"},
		{http.MethodPost, "/v1/tokens"},
		{http.MethodGet, "/v1/tokens"},
		{http.MethodDelete, "/v1/tokens/any"},
		{http.MethodPost, "/v1/tokens/any"},
		{http.MethodGet, "/v1/vnet-placements"},
		{http.MethodGet, "/v1/networks/net-a/peerings"},
	}
	for _, tc := range removed {
		code, _ := doJSON(t, env.client, tc.method, env.srv.URL+tc.path, "")
		if code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", tc.method, tc.path, code)
		}
	}
}

func TestCSRFOriginCheck(t *testing.T) {
	env := newAuthedEnv(t)

	// A write request carrying a session Cookie without Origin/Referer → 403.
	code, body := doJSONNoOrigin(t, env.client, http.MethodPost, env.srv.URL+"/v1/networks", `{"id":"no-origin","name":"x"}`)
	if code != http.StatusForbidden || body["error"] != "origin_mismatch" {
		t.Fatalf("missing origin = %d %v", code, body)
	}
	// Cross-site Origin → 403.
	req := newJSONRequest(t, http.MethodPost, env.srv.URL+"/v1/networks", `{"id":"cross-origin","name":"x"}`)
	req.Header.Set("Origin", "http://evil.example")
	if code, _ := doReq(t, env.client, req); code != http.StatusForbidden {
		t.Fatalf("cross origin = %d, want 403", code)
	}
	// Same host on a different port is allowed.
	req = newJSONRequest(t, http.MethodPost, env.srv.URL+"/v1/networks", `{"id":"same-host","name":"x"}`)
	req.Header.Set("Origin", "http://127.0.0.1:1")
	if code, body := doReq(t, env.client, req); code != http.StatusOK {
		t.Fatalf("same host origin = %d %v", code, body)
	}
	// Reads do not require Origin.
	code2, _ := doJSONNoOrigin(t, env.client, http.MethodGet, env.srv.URL+"/v1/networks", "")
	if code2 != http.StatusOK {
		t.Fatalf("GET without origin = %d", code2)
	}
	// Public login without a Cookie may omit Origin (CLI).
	code2, _ = doJSONNoOrigin(t, newJarClient(t), http.MethodPost, env.srv.URL+"/v1/auth/local/login",
		`{"username":"admin","password":`+quote(testPassword)+`}`)
	if code2 != http.StatusOK {
		t.Fatalf("public login without origin = %d", code2)
	}
}

func TestSessionCapAndPasswordChangeRevokesOthers(t *testing.T) {
	st, _ := seedAdminStore(t)
	srv := newTestServer(t, st, AuthConfig{})

	var clients []*http.Client
	for i := 0; i < maxSessionsPerUser+2; i++ {
		client, _ := loginAs(t, srv, "admin", testPassword)
		clients = append(clients, client)
		time.Sleep(2 * time.Millisecond)
	}
	for i := 0; i < 2; i++ {
		if code, _ := doJSON(t, clients[i], http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
			t.Fatalf("evicted session %d = %d, want 401", i, code)
		}
	}
	if code, _ := doJSON(t, clients[len(clients)-1], http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("newest session = %d, want 200", code)
	}

	// A password change revokes other sessions; the current session remains valid after rotation.
	a, _ := loginAs(t, srv, "admin", testPassword)
	b, _ := loginAs(t, srv, "admin", testPassword)
	code, body := doJSON(t, a, http.MethodPut, srv.URL+"/v1/auth/password",
		`{"old_password":`+quote(testPassword)+`,"new_password":"newpassword123"}`)
	if code != http.StatusOK {
		t.Fatalf("change password = %d %v", code, body)
	}
	if code, _ := doJSON(t, b, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("other session after change = %d, want 401", code)
	}
	if code, _ := doJSON(t, a, http.MethodGet, srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("rotated session = %d, want 200", code)
	}
}

func TestRequireAdmin(t *testing.T) {
	st, _ := seedAdminStore(t)
	user := mustCreateUser(t, st, "plain-user", store.UserRoleUser)
	srv := newTestServer(t, st, AuthConfig{})
	client, _ := loginAs(t, srv, user.Username, testPassword)

	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/users"},
		{http.MethodPost, "/v1/users"},
		{http.MethodGet, "/v1/relays/config"},
		{http.MethodPut, "/v1/relays/config"},
		{http.MethodGet, "/v1/audit"},
		{http.MethodGet, "/v1/audit/export"},
	} {
		code, body := doJSON(t, client, tc.method, srv.URL+tc.path, "{}")
		if code != http.StatusForbidden || body["error"] != "forbidden" {
			t.Errorf("%s %s = %d %v, want 403 forbidden", tc.method, tc.path, code, body)
		}
	}
}
