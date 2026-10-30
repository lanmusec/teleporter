package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func createInviteHTTP(t *testing.T, client *http.Client, base, network string) (string, string, map[string]any) {
	t.Helper()
	code, body := doJSON(t, client, http.MethodPost,
		base+"/v1/networks/"+network+"/gateway-invites", `{}`)
	if code != http.StatusCreated {
		t.Fatalf("create invite on %s = %d %v", network, code, body)
	}
	plaintext, _ := body["plaintext"].(string)
	if !strings.HasPrefix(plaintext, "tp-enr-") {
		t.Fatalf("plaintext = %v", body["plaintext"])
	}
	view, ok := body["invite"].(map[string]any)
	if !ok {
		t.Fatalf("invite view = %v", body)
	}
	id, _ := view["id"].(string)
	if id == "" || view["network"] != network {
		t.Fatalf("invite view = %v", view)
	}
	return id, plaintext, view
}

func TestGatewayInviteLifecycleAndPermissions(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "bob", store.UserRoleUser)
	carol := mustCreateUser(t, env.st, "carol", store.UserRoleUser)
	netA := createNetworkFor(t, env.st, alice.ID, "net-a")
	createNetworkFor(t, env.st, bob.ID, "net-b")
	addNetworkMemberFor(t, env.st, netA.UID, carol.ID, alice.ID)

	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	bobClient, _ := loginAs(t, env.srv, "bob", testPassword)
	carolClient, _ := loginAs(t, env.srv, "carol", testPassword)
	base := env.srv.URL

	// An empty list must be [].
	code, body := doJSON(t, carolClient, http.MethodGet,
		base+"/v1/networks/net-a/gateway-invites", "")
	if code != http.StatusOK {
		t.Fatalf("empty invite list = %d %v", code, body)
	}
	if invites, ok := body["invites"].([]any); !ok || len(invites) != 0 {
		t.Fatalf("empty invite list body = %v", body)
	}

	idA, plaintext, view := createInviteHTTP(t, aliceClient, base, "net-a")
	expires, err := time.Parse(time.RFC3339Nano, view["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	created, err := time.Parse(time.RFC3339Nano, view["created_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if d := expires.Sub(created); d != store.GatewayInviteTTL {
		t.Fatalf("invite TTL = %s, want %s", d, store.GatewayInviteTTL)
	}
	if view["created_by"] != float64(alice.ID) || view["created_by_username"] != "alice" {
		t.Fatalf("invite creator = %v", view)
	}
	idB, _, _ := createInviteHTTP(t, bobClient, base, "net-b")

	// Members can read but not write; non-members see nothing.
	code, body = doJSON(t, carolClient, http.MethodGet,
		base+"/v1/networks/net-a/gateway-invites", "")
	if code != http.StatusOK {
		t.Fatalf("member list = %d %v", code, body)
	}
	invites := body["invites"].([]any)
	if len(invites) != 1 || invites[0].(map[string]any)["id"] != idA {
		t.Fatalf("member list = %v", invites)
	}
	rawList, _ := json.Marshal(body)
	if strings.Contains(string(rawList), plaintext) || strings.Contains(string(rawList), "secret_hash") {
		t.Fatalf("list leaked secret: %s", rawList)
	}
	code, body = doJSON(t, bobClient, http.MethodGet,
		base+"/v1/networks/net-a/gateway-invites", "")
	if code != http.StatusNotFound {
		t.Fatalf("non-member list = %d %v", code, body)
	}

	if code, body := doJSON(t, carolClient, http.MethodPost,
		base+"/v1/networks/net-a/gateway-invites", `{}`); code != http.StatusForbidden {
		t.Fatalf("member create = %d %v", code, body)
	}
	if code, body := doJSON(t, carolClient, http.MethodPost,
		base+"/v1/networks/net-b/gateway-invites", `{}`); code != http.StatusNotFound {
		t.Fatalf("non-member create = %d %v", code, body)
	}
	if code, body := doJSON(t, carolClient, http.MethodDelete,
		base+"/v1/networks/net-a/gateway-invites/"+idA, ""); code != http.StatusForbidden {
		t.Fatalf("member revoke = %d %v", code, body)
	}
	if code, body := doJSON(t, bobClient, http.MethodDelete,
		base+"/v1/networks/net-b/gateway-invites/"+idA, ""); code != http.StatusNotFound {
		t.Fatalf("non-member revoke = %d %v", code, body)
	}
	// An administrator can access both networks, but a cross-network ID still cannot be revoked.
	if code, body := doJSON(t, env.client, http.MethodDelete,
		base+"/v1/networks/net-a/gateway-invites/"+idB, ""); code != http.StatusNotFound {
		t.Fatalf("cross-network admin revoke = %d %v", code, body)
	}

	// Legacy request fields must not be silently interpreted as one-time invites.
	for _, payload := range []string{
		`{"ttl_sec":60,"uses":2}`,
		`{"network":"net-a"}`,
		`{"uses":1}`,
		`null`,
		`[]`,
	} {
		if code, body := doJSON(t, aliceClient, http.MethodPost,
			base+"/v1/networks/net-a/gateway-invites", payload); code != http.StatusBadRequest || body["error"] != "invalid_json" {
			t.Fatalf("create with %s = %d %v, want 400 invalid_json", payload, code, body)
		}
	}

	// An empty body is equally valid.
	req := newJSONRequest(t, http.MethodPost, base+"/v1/networks/net-a/gateway-invites", "")
	req.Header.Set("Origin", "http://"+req.URL.Host)
	if code, body := doReq(t, aliceClient, req); code != http.StatusCreated {
		t.Fatalf("empty-body create = %d %v", code, body)
	}

	// Revocation: both owner and admin may do it; after revocation the invite disappears from the list and redemption fails.
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/gateway-invites/"+idA, ""); code != http.StatusOK || body["deleted"] != idA {
		t.Fatalf("owner revoke = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodDelete,
		base+"/v1/networks/net-b/gateway-invites/"+idB, ""); code != http.StatusOK || body["deleted"] != idB {
		t.Fatalf("admin revoke = %d %v", code, body)
	}
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/gateway-invites/"+idA, ""); code != http.StatusNotFound {
		t.Fatalf("revoke twice = %d %v", code, body)
	}
	code, body = doJSON(t, carolClient, http.MethodGet,
		base+"/v1/networks/net-a/gateway-invites", "")
	if code != http.StatusOK {
		t.Fatalf("list after revoke = %d %v", code, body)
	}
	if got := body["invites"].([]any); len(got) != 1 {
		t.Fatalf("invites after revoke = %v", got)
	}

	// A redeemed invite cannot be revoked.
	idRedeemed, plaintextRedeemed, _ := createInviteHTTP(t, aliceClient, base, "net-a")
	sum := sha256.Sum256([]byte(plaintextRedeemed))
	if _, err := env.st.RedeemGatewayInvite(context.Background(), sum[:], "peer-redeemed", time.Now()); err != nil {
		t.Fatalf("redeem invite: %v", err)
	}
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/gateway-invites/"+idRedeemed, ""); code != http.StatusNotFound {
		t.Fatalf("revoke redeemed invite = %d %v", code, body)
	}
}

func TestGatewayInviteAuditHasNoSecrets(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	createNetworkFor(t, env.st, alice.ID, "net-a")
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	base := env.srv.URL

	id, plaintext, _ := createInviteHTTP(t, aliceClient, base, "net-a")
	if code, body := doJSON(t, aliceClient, http.MethodDelete,
		base+"/v1/networks/net-a/gateway-invites/"+id, ""); code != http.StatusOK {
		t.Fatalf("revoke invite = %d %v", code, body)
	}

	events, err := env.st.ListAuditRange(context.Background(), store.AuditRangeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	byAction := map[string]store.AuditEvent{}
	for _, ev := range events {
		if strings.HasPrefix(ev.Action, "gateway_invite.") {
			byAction[ev.Action] = ev
		}
	}
	sum := sha256.Sum256([]byte(plaintext))
	hashHex := hex.EncodeToString(sum[:])
	for _, action := range []string{"gateway_invite.create", "gateway_invite.revoke"} {
		ev, ok := byAction[action]
		if !ok {
			t.Fatalf("missing audit %s (got %v)", action, byAction)
		}
		if ev.Target != "gateway_invite:"+id {
			t.Fatalf("audit target = %q", ev.Target)
		}
		raw, _ := json.Marshal(ev.Detail)
		if strings.Contains(string(raw), plaintext) || strings.Contains(string(raw), hashHex) ||
			strings.Contains(string(raw), "secret_hash") {
			t.Fatalf("audit %s leaked secret: %s", action, raw)
		}
	}
}

func TestGatewayInvitePendingLimit(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	net := createNetworkFor(t, env.st, alice.ID, "net-a")
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	base := env.srv.URL

	now := time.Now()
	for i := 0; i < store.MaxPendingGatewayInvitesPerNetwork; i++ {
		hash := sha256.Sum256([]byte("seed-" + string(rune('a'+i))))
		if err := env.st.CreateGatewayInvite(context.Background(), store.GatewayInvite{
			ID:         "seeded-" + string(rune('a'+i)),
			NetworkUID: net.UID,
			ExpiresAt:  now.Add(store.GatewayInviteTTL),
			CreatedAt:  now,
		}, hash[:]); err != nil {
			t.Fatalf("seed invite %d: %v", i, err)
		}
	}
	code, body := doJSON(t, aliceClient, http.MethodPost,
		base+"/v1/networks/net-a/gateway-invites", `{}`)
	if code != http.StatusTooManyRequests || body["error"] != "invite_limit" {
		t.Fatalf("create over pending limit = %d %v", code, body)
	}
}

func TestGatewayInviteCreateRateLimitPerUser(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	createNetworkFor(t, env.st, alice.ID, "net-a")
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)
	base := env.srv.URL

	for i := 0; i < maxGatewayInviteCreatesPerMinute; i++ {
		createInviteHTTP(t, aliceClient, base, "net-a")
	}
	code, body := doJSON(t, aliceClient, http.MethodPost,
		base+"/v1/networks/net-a/gateway-invites", `{}`)
	if code != http.StatusTooManyRequests || body["error"] != "rate_limited" {
		t.Fatalf("11th create by same user = %d %v, want 429 rate_limited", code, body)
	}

	// The administrator is a different user and counts independently.
	if code, body := doJSON(t, env.client, http.MethodPost,
		base+"/v1/networks/net-a/gateway-invites", `{}`); code != http.StatusCreated {
		t.Fatalf("admin create after alice limit = %d %v", code, body)
	}
}

func TestGatewayInviteExpiredNotListed(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "alice", store.UserRoleUser)
	net := createNetworkFor(t, env.st, alice.ID, "net-a")
	aliceClient, _ := loginAs(t, env.srv, "alice", testPassword)

	hash := sha256.Sum256([]byte("expired"))
	if err := env.st.CreateGatewayInvite(context.Background(), store.GatewayInvite{
		ID:         "expired-id",
		NetworkUID: net.UID,
		ExpiresAt:  time.Now().Add(-time.Second),
		CreatedAt:  time.Now().Add(-store.GatewayInviteTTL - time.Second),
	}, hash[:]); err != nil {
		t.Fatal(err)
	}
	code, body := doJSON(t, aliceClient, http.MethodGet,
		env.srv.URL+"/v1/networks/net-a/gateway-invites", "")
	if code != http.StatusOK {
		t.Fatalf("list expired = %d %v", code, body)
	}
	if got := body["invites"].([]any); len(got) != 0 {
		t.Fatalf("expired invite listed = %v", got)
	}
	if _, err := env.st.RedeemGatewayInvite(context.Background(), hash[:], "peer-x", time.Now()); !errors.Is(err, store.ErrGatewayInviteExpired) {
		t.Fatalf("redeem expired = %v, want ErrGatewayInviteExpired", err)
	}
}
