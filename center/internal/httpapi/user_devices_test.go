package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

type fakeOverlaySessions map[[2]uint64]bool

func (f fakeOverlaySessions) SessionStatus(userID, deviceID uint64) bool {
	return f[[2]uint64{userID, deviceID}]
}

func TestUserDeviceRoutes(t *testing.T) {
	st, _ := seedAdminStore(t)
	alice := mustCreateUser(t, st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, st, "bob", store.UserRoleUser)
	carol := mustCreateUser(t, st, "carol", store.UserRoleUser)
	ctx := context.Background()

	mustDevice := func(userID uint64, peerID, name, platform string) store.ClientDevice {
		t.Helper()
		d, err := st.CreateClientDevice(ctx, store.ClientDevice{
			UserID: userID, PeerID: peerID, Name: name, Platform: platform,
		})
		if err != nil {
			t.Fatalf("create device %s: %v", peerID, err)
		}
		return d
	}
	deviceA := mustDevice(alice.ID, "peer-a", "alpha", "linux")
	deviceB := mustDevice(alice.ID, "peer-b", "bravo", "darwin")
	bobDevice := mustDevice(bob.ID, "peer-c", "charlie", "windows")

	base := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	if err := st.TouchClientDevice(ctx, deviceA.ID, base); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchClientDevice(ctx, deviceB.ID, base.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchClientDevice(ctx, bobDevice.ID, base.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	h, err := Handler(Options{
		Store:  st,
		Log:    discardLogger(),
		Auth:   AuthConfig{},
		PeerID: "test-peer",
		OverlaySessions: fakeOverlaySessions{
			[2]uint64{alice.ID, deviceB.ID}: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	adminClient, _ := loginAs(t, srv, "admin", testPassword)
	aliceClient, _ := loginAs(t, srv, "alice", testPassword)
	baseURL := srv.URL

	if code, _ := doJSON(t, adminClient, http.MethodGet, baseURL+"/v1/devices", ""); code != http.StatusNotFound {
		t.Fatalf("top-level devices = %d, want 404", code)
	}
	if code, _ := doJSON(t, adminClient, http.MethodDelete,
		baseURL+"/v1/devices/"+itoa(deviceA.ID), ""); code != http.StatusNotFound {
		t.Fatalf("top-level device delete = %d, want 404", code)
	}

	code, body := doJSON(t, adminClient, http.MethodGet,
		baseURL+"/v1/users/"+itoa(alice.ID)+"/devices", "")
	if code != http.StatusOK {
		t.Fatalf("list user devices = %d %v", code, body)
	}
	devices, ok := body["devices"].([]any)
	if !ok || len(devices) != 2 {
		t.Fatalf("devices = %v, want 2 rows", body["devices"])
	}
	first := devices[0].(map[string]any)
	second := devices[1].(map[string]any)
	if first["id"].(float64) != float64(deviceB.ID) || second["id"].(float64) != float64(deviceA.ID) {
		t.Fatalf("device order = %v, %v; want newest first", first["id"], second["id"])
	}
	if first["online"] != true || second["online"] != false {
		t.Fatalf("online flags = %v, %v", first["online"], second["online"])
	}
	if _, ok := first["revoked_at"]; !ok || first["revoked_at"] != nil {
		t.Fatalf("revoked_at must be present and null: %v", first)
	}
	if _, ok := first["username"]; ok {
		t.Fatalf("user-scoped device view must not include username: %v", first)
	}

	code, body = doJSON(t, adminClient, http.MethodGet,
		baseURL+"/v1/users/"+itoa(carol.ID)+"/devices", "")
	if code != http.StatusOK {
		t.Fatalf("list empty user devices = %d %v", code, body)
	}
	if empty, ok := body["devices"].([]any); !ok || len(empty) != 0 {
		t.Fatalf("empty devices = %v, want []", body["devices"])
	}

	if code, _ := doJSON(t, aliceClient, http.MethodGet,
		baseURL+"/v1/users/"+itoa(alice.ID)+"/devices", ""); code != http.StatusForbidden {
		t.Fatalf("non-admin list = %d, want 403", code)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodDelete,
		baseURL+"/v1/users/"+itoa(alice.ID)+"/devices/"+itoa(deviceA.ID), ""); code != http.StatusForbidden {
		t.Fatalf("non-admin delete = %d, want 403", code)
	}
	if code, _ := doJSON(t, adminClient, http.MethodDelete,
		baseURL+"/v1/users/"+itoa(bob.ID)+"/devices/"+itoa(deviceA.ID), ""); code != http.StatusNotFound {
		t.Fatalf("cross-user delete = %d, want 404", code)
	}

	code, body = doJSON(t, adminClient, http.MethodDelete,
		baseURL+"/v1/users/"+itoa(alice.ID)+"/devices/"+itoa(deviceB.ID), "")
	if code != http.StatusOK {
		t.Fatalf("delete user device = %d %v", code, body)
	}
	if body["revoked"].(float64) != float64(deviceB.ID) || body["epoch"].(float64) != 1 {
		t.Fatalf("delete response = %v", body)
	}
	if body["overlay_released"] != false {
		t.Fatalf("overlay_released = %v, want false without revoker", body["overlay_released"])
	}

	_, body = doJSON(t, adminClient, http.MethodGet,
		baseURL+"/v1/users/"+itoa(alice.ID)+"/devices", "")
	first = body["devices"].([]any)[0].(map[string]any)
	if first["id"].(float64) != float64(deviceB.ID) ||
		first["status"] != "revoked" || first["online"] != false {
		t.Fatalf("revoked device view = %v", first)
	}

	if code, _ := doJSON(t, adminClient, http.MethodDelete,
		baseURL+"/v1/users/"+itoa(alice.ID)+"/devices/"+itoa(deviceB.ID), ""); code != http.StatusNotFound {
		t.Fatalf("delete revoked device = %d, want 404", code)
	}
	for _, path := range []string{
		"/v1/users/nope/devices",
		"/v1/users/0/devices",
	} {
		if code, _ := doJSON(t, adminClient, http.MethodGet, baseURL+path, ""); code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400", path, code)
		}
	}
	for _, path := range []string{
		"/v1/users/" + itoa(alice.ID) + "/devices/nope",
		"/v1/users/" + itoa(alice.ID) + "/devices/0",
	} {
		if code, _ := doJSON(t, adminClient, http.MethodDelete, baseURL+path, ""); code != http.StatusBadRequest {
			t.Fatalf("DELETE %s = %d, want 400", path, code)
		}
	}
}
