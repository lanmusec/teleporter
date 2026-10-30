package httpapi

import (
	"net/http"
	"testing"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func TestUsersLifecycle(t *testing.T) {
	env := newAuthedEnv(t)
	base := env.srv.URL

	// Create user: password change is forced by default.
	code, body := doJSON(t, env.client, http.MethodPost, base+"/v1/users",
		`{"username":"dave","password":"password456","role":"user"}`)
	if code != http.StatusOK {
		t.Fatalf("create user = %d %v", code, body)
	}
	daveView := body["user"].(map[string]any)
	if daveView["role"] != store.UserRoleUser || daveView["must_change_password"] != true {
		t.Fatalf("created user = %v", daveView)
	}
	daveID := uint64(daveView["id"].(float64))

	// Conflict/validation errors.
	cases := []struct {
		body string
		code int
		err  string
	}{
		{`{"username":"dave","password":"password456","role":"user"}`, http.StatusConflict, "user_exists"},
		{`{"username":"bad","password":"password456","role":"root"}`, http.StatusBadRequest, "invalid_role"},
		{`{"username":"ab","password":"password456","role":"user"}`, http.StatusBadRequest, "invalid_username"},
		{`{"username":"shortpw","password":"short","role":"user"}`, http.StatusBadRequest, "invalid_password"},
	}
	for _, tc := range cases {
		code, body := doJSON(t, env.client, http.MethodPost, base+"/v1/users", tc.body)
		if code != tc.code || body["error"] != tc.err {
			t.Errorf("create %s = %d %v, want %d %s", tc.body, code, body, tc.code, tc.err)
		}
	}

	// The list includes the new user and does not leak password hashes.
	code, body = doJSON(t, env.client, http.MethodGet, base+"/v1/users", "")
	if code != http.StatusOK {
		t.Fatalf("list users = %d", code)
	}
	users := body["users"].([]any)
	if len(users) != 2 {
		t.Fatalf("users = %v", users)
	}
	for _, raw := range users {
		u := raw.(map[string]any)
		if _, ok := u["password_hash"]; ok {
			t.Fatalf("user view exposes password_hash: %v", u)
		}
	}

	// A new user is under the forced password change restriction after login.
	daveClient, _ := loginAs(t, env.srv, "dave", "password456")
	if code, body := doJSON(t, daveClient, http.MethodGet, base+"/v1/networks", ""); code != http.StatusForbidden || body["error"] != "password_change_required" {
		t.Fatalf("restricted user networks = %d %v", code, body)
	}
	if code, _ := doJSON(t, daveClient, http.MethodPut, base+"/v1/auth/password",
		`{"old_password":"password456","new_password":"changedpass1"}`); code != http.StatusOK {
		t.Fatalf("dave change password = %d", code)
	}
	if code, _ := doJSON(t, daveClient, http.MethodGet, base+"/v1/networks", ""); code != http.StatusOK {
		t.Fatalf("dave networks after change = %d", code)
	}

	// Administrator password reset: revokes all sessions and requires a password change at next login.
	code, body = doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(daveID)+"/password",
		`{"password":"resetpass123"}`)
	if code != http.StatusOK {
		t.Fatalf("reset password = %d %v", code, body)
	}
	if code, _ := doJSON(t, daveClient, http.MethodGet, base+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("dave session after reset = %d, want 401", code)
	}
	daveClient, _ = loginAs(t, env.srv, "dave", "resetpass123")
	if code, body := doJSON(t, daveClient, http.MethodGet, base+"/v1/networks", ""); code != http.StatusForbidden || body["error"] != "password_change_required" {
		t.Fatalf("restricted after reset = %d %v", code, body)
	}

	// Disable: login is rejected; re-enabling restores it.
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(daveID)+"/disabled",
		`{"disabled":true}`); code != http.StatusOK {
		t.Fatalf("disable = %d %v", code, body)
	}
	if code, body := doJSON(t, newJarClient(t), http.MethodPost, base+"/v1/auth/local/login",
		`{"username":"dave","password":"resetpass123"}`); code != http.StatusUnauthorized || body["error"] != "account_disabled" {
		t.Fatalf("disabled login = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(daveID)+"/disabled",
		`{"disabled":false}`); code != http.StatusOK {
		t.Fatalf("enable = %d %v", code, body)
	}
	// A successful login suffices (still under the password change restriction).
	loginAs(t, env.srv, "dave", "resetpass123")

	// Role changes: user -> admin -> user.
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(daveID)+"/role",
		`{"role":"admin"}`); code != http.StatusOK {
		t.Fatalf("promote = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(daveID)+"/role",
		`{"role":"nope"}`); code != http.StatusBadRequest || body["error"] != "invalid_role" {
		t.Fatalf("invalid role = %d %v", code, body)
	}

	// Cannot disable yourself.
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(env.user.ID)+"/disabled",
		`{"disabled":true}`); code != http.StatusConflict || body["error"] != "self_disable" {
		t.Fatalf("self disable = %d %v", code, body)
	}
	// The last enabled admin cannot be demoted (dave is currently an admin too; demote dave first, then self).
	if code, _ := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(daveID)+"/role",
		`{"role":"user"}`); code != http.StatusOK {
		t.Fatalf("demote dave = %d", code)
	}
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(env.user.ID)+"/role",
		`{"role":"user"}`); code != http.StatusConflict || body["error"] != "last_admin" {
		t.Fatalf("self demote last admin = %d %v", code, body)
	}

	// An administrator resetting their own password: keep the current session and do not force a password change.
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/users/"+itoa(env.user.ID)+"/password",
		`{"password":"adminpass456"}`); code != http.StatusOK {
		t.Fatalf("self reset = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, base+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("admin session after self reset = %d", code)
	}

	// User creation/role changes are both written to the global audit.
	code, body = doJSON(t, env.client, http.MethodGet, base+"/v1/audit?action=user.create", "")
	if code != http.StatusOK {
		t.Fatalf("audit = %d", code)
	}
	if len(body["events"].([]any)) == 0 {
		t.Fatal("user.create audit missing")
	}
}

func TestUsersNotFound(t *testing.T) {
	env := newAuthedEnv(t)
	base := env.srv.URL
	for _, path := range []string{
		"/v1/users/999/password",
		"/v1/users/999/disabled",
		"/v1/users/999/role",
	} {
		code, body := doJSON(t, env.client, http.MethodPut, base+path, `{"password":"password456","disabled":false,"role":"user"}`)
		if code != http.StatusNotFound || body["error"] != "user_not_found" {
			t.Errorf("%s = %d %v, want 404 user_not_found", path, code, body)
		}
	}
}

func TestDisabledUserSessionsRevoked(t *testing.T) {
	env := newAuthedEnv(t)
	u := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	client, _ := loginAs(t, env.srv, "bob", testPassword)
	if code, _ := doJSON(t, client, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusOK {
		t.Fatalf("bob me = %d", code)
	}
	code, body := doJSON(t, env.client, http.MethodPut, env.srv.URL+"/v1/users/"+itoa(u.ID)+"/disabled",
		`{"disabled":true}`)
	if code != http.StatusOK {
		t.Fatalf("disable bob = %d %v", code, body)
	}
	if code, _ := doJSON(t, client, http.MethodGet, env.srv.URL+"/v1/auth/me", ""); code != http.StatusUnauthorized {
		t.Fatalf("bob after disable = %d, want 401", code)
	}
}
