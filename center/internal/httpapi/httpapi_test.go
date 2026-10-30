package httpapi

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
)

func TestHealthzEnrollEndpoints(t *testing.T) {
	st := store.NewMem()
	h, err := Handler(Options{Store: st, Log: discardLogger(), PeerID: "peer-x"})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	code, body := doJSON(t, newJarClient(t), http.MethodGet, srv.URL+"/v1/healthz", "")
	if code != http.StatusOK || body["status"] != "ok" || body["peer_id"] != "peer-x" {
		t.Fatalf("healthz = %d %v", code, body)
	}
	eps, ok := body["enroll_endpoints"].([]any)
	if !ok || len(eps) != 0 {
		t.Fatalf("enroll_endpoints must be [] not null: %v", body["enroll_endpoints"])
	}

	h2, err := Handler(Options{
		Store: st, Log: discardLogger(), PeerID: "peer-y",
		EnrollEndpoints: []string{"/ip4/203.0.113.9/udp/4001/quic-v1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := newHTTPTestServer(t, h2)
	_, body = doJSON(t, newJarClient(t), http.MethodGet, srv2.URL+"/v1/healthz", "")
	if len(body["enroll_endpoints"].([]any)) != 1 {
		t.Fatalf("enroll_endpoints = %v", body["enroll_endpoints"])
	}
}

type fakeOverlayStatus struct {
	onlineSince time.Time
	stats       overlayapi.Stats
}

func (f *fakeOverlayStatus) Stats(onlineSince time.Time) overlayapi.Stats {
	f.onlineSince = onlineSince
	return f.stats
}

func TestHealthzOverlaySummary(t *testing.T) {
	status := &fakeOverlayStatus{stats: overlayapi.Stats{
		Networks: 2, Clients: 5, Sites: 3, OnlineSites: 2,
		ConflictGroups: 1, ConflictPrefixes: 2, AccessGrants: 7,
		UnmappableAccessGrants: 1, Revision: 42,
	}}
	h, err := Handler(Options{
		Store: store.NewMem(), Log: discardLogger(), PeerID: "peer-x",
		OverlayStatus: status, OverlayGatewayTTL: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPTestServer(t, h)
	before := time.Now()
	code, body := doJSON(t, newJarClient(t), http.MethodGet, srv.URL+"/v1/healthz", "")
	if code != http.StatusOK {
		t.Fatalf("healthz = %d %v", code, body)
	}
	overlay, ok := body["overlay"].(map[string]any)
	if !ok {
		t.Fatalf("overlay summary missing: %v", body)
	}
	for key, want := range map[string]float64{
		"networks": 2, "clients": 5, "sites": 3, "online_sites": 2,
		"conflict_groups": 1, "conflict_prefixes": 2, "access_grants": 7,
		"unmappable_access_grants": 1, "revision": 42,
	} {
		if got, _ := overlay[key].(float64); got != want {
			t.Fatalf("overlay.%s = %v, want %v", key, overlay[key], want)
		}
	}
	if status.onlineSince.Before(before.Add(-31*time.Second)) || status.onlineSince.After(time.Now()) {
		t.Fatalf("onlineSince = %s, want approximately now-30s", status.onlineSince)
	}
}

func TestNetworkCRUDAndAccess(t *testing.T) {
	env := newAuthedEnv(t)
	ctx := context.Background()
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	mustCreateUser(t, env.st, "carol", store.UserRoleUser)
	dave := mustCreateUser(t, env.st, "dave", store.UserRoleUser)
	if err := env.st.SetUserDisabled(ctx, dave.ID, true); err != nil {
		t.Fatal(err)
	}
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)
	base := env.srv.URL

	// Any logged-in user can create a network and become its owner.
	code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks",
		`{"id":"net-a","name":"Alice Net"}`)
	if code != http.StatusOK {
		t.Fatalf("alice create network = %d %v", code, body)
	}
	nv := body["network"].(map[string]any)
	if nv["id"] != "net-a" || nv["owner_user_id"] != float64(alice.ID) || nv["access"] != networkAccessOwner {
		t.Fatalf("created network = %v", nv)
	}
	// Global slug conflict.
	if code, body := doJSON(t, bobClient, http.MethodPost, base+"/v1/networks",
		`{"id":"net-a","name":"dup"}`); code != http.StatusConflict || body["error"] != "network_exists" {
		t.Fatalf("duplicate network = %d %v", code, body)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks",
		`{"id":"Bad ID","name":"x"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid id = %d", code)
	}

	// List visibility: admin sees all; owner sees their own; non-members see none.
	_, body = doJSON(t, env.client, http.MethodGet, base+"/v1/networks", "")
	nets := body["networks"].([]any)
	if len(nets) != 1 {
		t.Fatalf("admin networks = %v", nets)
	}
	adminView := nets[0].(map[string]any)
	if adminView["access"] != networkAccessAdmin || adminView["owner_username"] != "alice" ||
		adminView["nodes"] != float64(0) {
		t.Fatalf("admin network view = %v", adminView)
	}
	_, body = doJSON(t, aliceClient, http.MethodGet, base+"/v1/networks", "")
	if body["networks"].([]any)[0].(map[string]any)["access"] != networkAccessOwner {
		t.Fatalf("alice networks = %v", body)
	}
	_, body = doJSON(t, carolClient, http.MethodGet, base+"/v1/networks", "")
	if len(body["networks"].([]any)) != 0 {
		t.Fatalf("carol networks = %v", body)
	}
	// Non-members get 404 without leaking existence.
	if code, _ := doJSON(t, carolClient, http.MethodGet, base+"/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("carol detail = %d, want 404", code)
	}
	if code, _ := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/nodes", ""); code != http.StatusNotFound {
		t.Fatalf("bob nodes before join = %d, want 404", code)
	}

	// Owner adds a read-only member: only existing, enabled users.
	code, body = doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"bob"}`)
	if code != http.StatusOK || body["member"].(map[string]any)["username"] != "bob" {
		t.Fatalf("add bob = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"bob"}`); code != http.StatusConflict || body["error"] != "already_member" {
		t.Fatalf("duplicate member = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"ghost"}`); code != http.StatusNotFound || body["error"] != "user_not_found" {
		t.Fatalf("unknown member = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/members",
		`{"username":"dave"}`); code != http.StatusConflict || body["error"] != "user_disabled" {
		t.Fatalf("disabled member = %d %v", code, body)
	}

	// Members can read all resources.
	code, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks", "")
	if body["networks"].([]any)[0].(map[string]any)["access"] != networkAccessMember {
		t.Fatalf("bob networks = %v", body)
	}
	code, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a", "")
	if code != http.StatusOK || body["access"] != networkAccessMember ||
		body["network"].(map[string]any)["owner_username"] != "alice" {
		t.Fatalf("bob detail = %d %v", code, body)
	}
	for _, path := range []string{
		"/v1/networks/net-a/nodes",
		"/v1/networks/net-a/pending",
		"/v1/networks/net-a/members",
	} {
		if code, body := doJSON(t, bobClient, http.MethodGet, base+path, ""); code != http.StatusOK {
			t.Errorf("member GET %s = %d %v", path, code, body)
		}
	}

	// All write routes return 403 for members (authorization precedes resource validation).
	writeCases := []struct{ method, path, body string }{
		{http.MethodPost, "/v1/networks/net-a/nodes/peer-x/revoke", ""},
		{http.MethodPost, "/v1/networks/net-a/members", `{"username":"carol"}`},
		{http.MethodDelete, "/v1/networks/net-a/members/" + itoa(alice.ID), ""},
		{http.MethodDelete, "/v1/networks/net-a", ""},
		{http.MethodPost, "/v1/networks/net-a/gateway-invites", `{}`},
	}
	for _, tc := range writeCases {
		code, body := doJSON(t, bobClient, tc.method, base+tc.path, tc.body)
		if code != http.StatusForbidden {
			t.Errorf("member %s %s = %d %v, want 403", tc.method, tc.path, code, body)
		}
	}

	// Member management: the owner cannot be removed; the owner can remove members.
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/members/"+itoa(alice.ID), ""); code != http.StatusConflict || body["error"] != "owner_remove" {
		t.Fatalf("remove owner = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/members/"+itoa(bob.ID), ""); code != http.StatusOK {
		t.Fatalf("remove bob = %d %v", code, body)
	}
	if code, _ := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("bob after removal = %d, want 404", code)
	}

	// Deleting a network: 409 while nodes exist; succeeds once empty.
	net, err := env.st.GetNetworkByID(ctx, "net-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.st.PutNode(ctx, store.Node{PeerID: "peer-a", NetworkUID: net.UID}); err != nil {
		t.Fatal(err)
	}
	if code, _ := doJSON(t, aliceClient, http.MethodDelete, base+"/v1/networks/net-a", ""); code != http.StatusConflict {
		t.Fatalf("delete non-empty = %d, want 409", code)
	}
	if err := env.st.DeleteNode(ctx, "peer-a"); err != nil {
		t.Fatal(err)
	}
	if code, body := doJSON(t, aliceClient, http.MethodDelete, base+"/v1/networks/net-a", ""); code != http.StatusOK {
		t.Fatalf("delete network = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, base+"/v1/networks/net-a", ""); code != http.StatusNotFound {
		t.Fatalf("deleted network detail = %d", code)
	}

	// Critical actions are all written to the global audit.
	_, body = doJSON(t, env.client, http.MethodGet, base+"/v1/audit?limit=500", "")
	actions := map[string]bool{}
	for _, raw := range body["events"].([]any) {
		actions[raw.(map[string]any)["action"].(string)] = true
	}
	for _, want := range []string{"network.create", "member.add", "member.remove", "network.delete"} {
		if !actions[want] {
			t.Errorf("audit missing %s (got %v)", want, actions)
		}
	}
}

func TestNetworkNodeResources(t *testing.T) {
	env := newAuthedEnv(t)
	ctx := context.Background()
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	mustCreateUser(t, env.st, "carol", store.UserRoleUser)
	net := createNetworkFor(t, env.st, alice.ID, "net-a")
	addNetworkMemberFor(t, env.st, net.UID, bob.ID, alice.ID)
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)
	base := env.srv.URL

	if _, err := env.st.PutNode(ctx, store.Node{
		PeerID: "peer-a", NetworkUID: net.UID,
	}); err != nil {
		t.Fatal(err)
	}
	// Node read.
	code, body := doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/nodes", "")
	if code != http.StatusOK || len(body["nodes"].([]any)) != 1 {
		t.Fatalf("bob nodes = %d %v", code, body)
	}
	nodeView := body["nodes"].([]any)[0].(map[string]any)
	if nodeView["peer_id"] != "peer-a" {
		t.Fatalf("node view = %v", body)
	}

	// Pending nodes.
	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "peer-pending", NetworkUID: net.UID}); err != nil {
		t.Fatal(err)
	}
	code, body = doJSON(t, bobClient, http.MethodGet, base+"/v1/networks/net-a/pending", "")
	if code != http.StatusOK || len(body["pending"].([]any)) != 1 {
		t.Fatalf("pending = %d %v", code, body)
	}
	if code, _ := doJSON(t, carolClient, http.MethodGet, base+"/v1/networks/net-a/pending", ""); code != http.StatusNotFound {
		t.Fatalf("non-member pending = %d, want 404", code)
	}

	// Revoke: member gets 403; the owner succeeds and clears the node/known peer/overlay.
	if code, _ := doJSON(t, bobClient, http.MethodPost, base+"/v1/networks/net-a/nodes/peer-a/revoke", ""); code != http.StatusForbidden {
		t.Fatalf("member revoke = %d", code)
	}
	code, body = doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/nodes/peer-a/revoke", "")
	if code != http.StatusOK {
		t.Fatalf("owner revoke = %d %v", code, body)
	}
	if _, err := env.st.GetNode(ctx, "peer-a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("node after revoke: %v", err)
	}
	code, body = doJSON(t, aliceClient, http.MethodPost, base+"/v1/networks/net-a/nodes/peer-pending/revoke", "")
	if code != http.StatusOK {
		t.Fatalf("revoke pending = %d %v", code, body)
	}
	if _, err := env.st.GetKnownPeer(ctx, "peer-pending"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("known peer after revoke: %v", err)
	}
}

func TestRelayConfigAndListing(t *testing.T) {
	env := newAuthedEnv(t)
	mustCreateUser(t, env.st, "plain-user", store.UserRoleUser)
	userClient, _ := loginAs(t, env.srv, "plain-user", testPassword)
	base := env.srv.URL

	// All logged-in users can view the relay list.
	if code, body := doJSON(t, userClient, http.MethodGet, base+"/v1/relays", ""); code != http.StatusOK || len(body["relays"].([]any)) != 0 {
		t.Fatalf("list relays = %d %v", code, body)
	}
	// Only administrators can read/write the configuration.
	if code, _ := doJSON(t, userClient, http.MethodGet, base+"/v1/relays/config", ""); code != http.StatusForbidden {
		t.Fatalf("user get relay config = %d", code)
	}
	if code, _ := doJSON(t, userClient, http.MethodPut, base+"/v1/relays/config",
		`{"region":"x","max_reservations":1,"circuit_duration_sec":1,"circuit_data_bytes":1}`); code != http.StatusForbidden {
		t.Fatalf("user put relay config = %d", code)
	}
	cfg := `{"region":"test","max_reservations":7,"circuit_duration_sec":60,"circuit_data_bytes":1048576}`
	code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config", cfg)
	if code != http.StatusOK {
		t.Fatalf("admin put relay config = %d %v", code, body)
	}
	code, body = doJSON(t, env.client, http.MethodGet, base+"/v1/relays/config", "")
	got := body["config"].(map[string]any)
	if code != http.StatusOK || got["region"] != "test" || got["max_reservations"] != float64(7) {
		t.Fatalf("get relay config = %d %v", code, body)
	}
	// 0/0 means no per-circuit limit; disabling only one of the two is an invalid combination.
	if code, body := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config",
		`{"region":"test","max_reservations":7,"circuit_duration_sec":0,"circuit_data_bytes":0}`); code != http.StatusOK {
		t.Fatalf("unlimited relay config = %d %v", code, body)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config",
		`{"region":"test","max_reservations":7,"circuit_duration_sec":0,"circuit_data_bytes":1048576}`); code != http.StatusBadRequest {
		t.Fatalf("mixed relay circuit limits = %d, want 400", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodPut, base+"/v1/relays/config", `{"region":""}`); code != http.StatusBadRequest {
		t.Fatalf("invalid relay config = %d", code)
	}

	if err := env.st.PutRelay(context.Background(), store.Relay{
		PeerID: "relay-1", Addrs: []string{"/ip4/127.0.0.1/udp/1/quic-v1"}, Region: "test", MaxReservations: 7,
	}); err != nil {
		t.Fatal(err)
	}
	code, body = doJSON(t, userClient, http.MethodGet, base+"/v1/relays", "")
	if code != http.StatusOK || len(body["relays"].([]any)) != 1 {
		t.Fatalf("relays after register = %d %v", code, body)
	}

	// relay.config is audited.
	_, body = doJSON(t, env.client, http.MethodGet, base+"/v1/audit?action=relay.config", "")
	if len(body["events"].([]any)) == 0 {
		t.Fatal("relay.config audit missing")
	}
}
