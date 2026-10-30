package httpapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func TestNormalizeDisplayName(t *testing.T) {
	maxName := strings.Repeat("网", 64)
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "empty", raw: "", want: ""},
		{name: "whitespace clears", raw: "   ", want: ""},
		{name: "trim", raw: "  Tokyo Edge  ", want: "Tokyo Edge"},
		{name: "max runes", raw: maxName, want: maxName},
		{name: "too long", raw: maxName + "关", wantErr: true},
		{name: "control character", raw: "bad\x00name", wantErr: true},
		{name: "newline", raw: "bad\nname", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeDisplayName(tc.raw)
			if tc.wantErr {
				if !errors.Is(err, errInvalidDisplayName) {
					t.Fatalf("normalizeDisplayName(%q) err = %v, want errInvalidDisplayName", tc.raw, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("normalizeDisplayName(%q) = %q, %v, want %q", tc.raw, got, err, tc.want)
			}
		})
	}
}

func TestDecodeDisplayNameBody(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		want    string
		wantErr bool
		invalid bool // errInvalidDisplayName rather than a JSON/shape error
	}{
		{name: "empty body", body: "", want: ""},
		{name: "empty object", body: "{}", want: ""},
		{name: "trim", body: `{"display_name":"  NAS  "}`, want: "NAS"},
		{name: "null body", body: "null", wantErr: true},
		{name: "wrong type", body: `{"display_name":7}`, wantErr: true},
		{name: "unknown field", body: `{"display_name":"x","ttl_sec":5}`, wantErr: true},
		{name: "trailing data", body: `{"display_name":"x"}{}`, wantErr: true},
		{name: "control character", body: `{"display_name":"bad\u0001name"}`, wantErr: true, invalid: true},
		{name: "too long", body: `{"display_name":"` + strings.Repeat("a", 65) + `"}`, wantErr: true, invalid: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := newJSONRequest(t, http.MethodPut, "http://example.test/name", tc.body)
			rec := httptest.NewRecorder()
			got, err := decodeDisplayNameBody(rec, req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("decodeDisplayNameBody(%q) = %q, nil, want error", tc.body, got)
				}
				if errors.Is(err, errInvalidDisplayName) != tc.invalid {
					t.Fatalf("decodeDisplayNameBody(%q) err = %v, invalid=%v", tc.body, err, tc.invalid)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("decodeDisplayNameBody(%q) = %q, %v, want %q", tc.body, got, err, tc.want)
			}
		})
	}
}

func TestDisplayNameDecodeErrorCodes(t *testing.T) {
	cases := []struct {
		body string
		code string
	}{
		{body: `{"display_name":`, code: "invalid_json"},
		{body: `{"display_name":1}`, code: "invalid_json"},
		{body: `{"display_name":"` + strings.Repeat("a", 65) + `"}`, code: "invalid_display_name"},
	}
	for _, tc := range cases {
		req := newJSONRequest(t, http.MethodPut, "http://example.test/name", tc.body)
		rec := httptest.NewRecorder()
		_, err := decodeDisplayNameBody(rec, req)
		if err == nil {
			t.Fatalf("decodeDisplayNameBody(%q) succeeded", tc.body)
		}
		out := httptest.NewRecorder()
		writeDisplayNameDecodeError(out, err)
		if out.Code != http.StatusBadRequest || !strings.Contains(out.Body.String(), `"error":"`+tc.code+`"`) {
			t.Fatalf("decode error %q = %d %s", tc.body, out.Code, out.Body.String())
		}
	}
}

func TestRelayDisplayNameAPI(t *testing.T) {
	env := newAuthedEnv(t)
	mustCreateUser(t, env.st, "relay-viewer", store.UserRoleUser)
	viewerClient, _ := loginAs(t, env.srv, "relay-viewer", testPassword)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, r := range []store.Relay{
		{PeerID: "relay-a", Addrs: []string{"/ip4/203.0.113.31/udp/4001/quic-v1"}, Region: "tokyo", MaxReservations: 10, LastSeen: now},
		{PeerID: "relay-b", Addrs: []string{"/ip4/203.0.113.32/udp/4001/quic-v1"}, Region: "osaka", MaxReservations: 10, LastSeen: now},
	} {
		if err := env.st.PutRelay(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	base := env.srv.URL
	rename := func(client *http.Client, peer, body string) (int, map[string]any) {
		return doJSON(t, client, http.MethodPut, base+"/v1/relays/"+peer+"/name", body)
	}

	if code, body := rename(viewerClient, "relay-a", `{"display_name":"Tokyo Edge"}`); code != http.StatusForbidden {
		t.Fatalf("non-admin relay rename = %d %v", code, body)
	}
	if code, body := rename(env.client, "relay-a", `{"display_name":"Tokyo Edge"}`); code != http.StatusOK ||
		body["peer_id"] != "relay-a" || body["display_name"] != "Tokyo Edge" {
		t.Fatalf("admin relay rename = %d %v", code, body)
	}

	_, list := doJSON(t, viewerClient, http.MethodGet, base+"/v1/relays", "")
	relays, ok := list["relays"].([]any)
	if !ok || len(relays) != 2 {
		t.Fatalf("relay list = %v", list)
	}
	names := map[string]string{}
	for _, raw := range relays {
		row := raw.(map[string]any)
		name, _ := row["display_name"].(string)
		names[row["peer_id"].(string)] = name
	}
	if names["relay-a"] != "Tokyo Edge" {
		t.Fatalf("relay display_name missing from list: %+v", names)
	}

	cases := []struct {
		name    string
		peer    string
		body    string
		code    int
		errCode string
	}{
		{name: "duplicate", peer: "relay-b", body: `{"display_name":"tokyo edge"}`, code: http.StatusConflict, errCode: "display_name_conflict"},
		{name: "missing relay", peer: "relay-missing", body: `{"display_name":"x"}`, code: http.StatusNotFound, errCode: "not_found"},
		{name: "malformed json", peer: "relay-b", body: `{"display_name":`, code: http.StatusBadRequest, errCode: "invalid_json"},
		{name: "unknown field", peer: "relay-b", body: `{"display_name":"x","ttl_sec":1}`, code: http.StatusBadRequest, errCode: "invalid_json"},
		{name: "null body", peer: "relay-b", body: `null`, code: http.StatusBadRequest, errCode: "invalid_json"},
		{name: "too long", peer: "relay-b", body: `{"display_name":"` + strings.Repeat("a", 65) + `"}`, code: http.StatusBadRequest, errCode: "invalid_display_name"},
		{name: "control character", peer: "relay-b", body: `{"display_name":"bad\u0001name"}`, code: http.StatusBadRequest, errCode: "invalid_display_name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := rename(env.client, tc.peer, tc.body)
			if code != tc.code || body["error"] != tc.errCode {
				t.Fatalf("rename(%s) = %d %v, want %d %s", tc.body, code, body, tc.code, tc.errCode)
			}
		})
	}

	// After clearing, the name can be reused by another relay.
	if code, body := rename(env.client, "relay-a", `{"display_name":"   "}`); code != http.StatusOK || body["display_name"] != "" {
		t.Fatalf("clear relay name = %d %v", code, body)
	}
	if code, body := rename(env.client, "relay-b", `{"display_name":"Tokyo Edge"}`); code != http.StatusOK ||
		body["display_name"] != "Tokyo Edge" {
		t.Fatalf("reuse relay name = %d %v", code, body)
	}
	_, list = doJSON(t, viewerClient, http.MethodGet, base+"/v1/relays", "")
	for _, raw := range list["relays"].([]any) {
		row := raw.(map[string]any)
		switch row["peer_id"] {
		case "relay-a":
			if _, ok := row["display_name"]; ok {
				t.Fatalf("cleared relay still has display_name: %v", row)
			}
		case "relay-b":
			if row["display_name"] != "Tokyo Edge" {
				t.Fatalf("relay-b name = %v", row)
			}
		}
	}

	_, audit := doJSON(t, env.client, http.MethodGet, base+"/v1/audit?action=relay.rename", "")
	events, ok := audit["events"].([]any)
	if !ok || len(events) == 0 {
		t.Fatalf("relay.rename audit missing: %v", audit)
	}
}

func TestGatewayDisplayNameAPI(t *testing.T) {
	env := newAuthedEnv(t)
	alice := mustCreateUser(t, env.st, "gw-owner", store.UserRoleUser)
	bob := mustCreateUser(t, env.st, "gw-other", store.UserRoleUser)
	member := mustCreateUser(t, env.st, "gw-member", store.UserRoleUser)
	netA := createNetworkFor(t, env.st, alice.ID, "display-gw-a")
	netB := createNetworkFor(t, env.st, bob.ID, "display-gw-b")
	addNetworkMemberFor(t, env.st, netA.UID, member.ID, alice.ID)
	aliceClient, _ := loginAs(t, env.srv, "gw-owner", testPassword)
	bobClient, _ := loginAs(t, env.srv, "gw-other", testPassword)
	memberClient, _ := loginAs(t, env.srv, "gw-member", testPassword)
	base := env.srv.URL
	ctx := context.Background()
	createInvite := func(client *http.Client, network, body string) (int, map[string]any) {
		return doJSON(t, client, http.MethodPost, base+"/v1/networks/"+network+"/gateway-invites", body)
	}

	if code, body := createInvite(memberClient, "display-gw-a", `{"display_name":"Office Gateway"}`); code != http.StatusForbidden {
		t.Fatalf("read-only member create named invite = %d %v", code, body)
	}
	code, body := createInvite(aliceClient, "display-gw-a", `{"display_name":"Office Gateway"}`)
	if code != http.StatusCreated {
		t.Fatalf("create named invite = %d %v", code, body)
	}
	view := body["invite"].(map[string]any)
	if view["display_name"] != "Office Gateway" {
		t.Fatalf("invite view = %v", view)
	}
	plaintext, _ := body["plaintext"].(string)
	if plaintext == "" {
		t.Fatalf("invite plaintext missing: %v", body)
	}
	if code, body := createInvite(env.client, "display-gw-a", `{"display_name":"office gateway"}`); code != http.StatusConflict ||
		body["error"] != "display_name_conflict" {
		t.Fatalf("duplicate invite name = %d %v", code, body)
	}
	// The same name may exist in another network.
	if code, body := createInvite(bobClient, "display-gw-b", `{"display_name":"office gateway"}`); code != http.StatusCreated {
		t.Fatalf("cross-network invite name = %d %v", code, body)
	}
	for _, tc := range []struct {
		name    string
		body    string
		code    int
		errCode string
	}{
		{name: "too long", body: `{"display_name":"` + strings.Repeat("a", 65) + `"}`, code: http.StatusBadRequest, errCode: "invalid_display_name"},
		{name: "unknown field", body: `{"display_name":"x","ttl_sec":5}`, code: http.StatusBadRequest, errCode: "invalid_json"},
		{name: "null body", body: `null`, code: http.StatusBadRequest, errCode: "invalid_json"},
	} {
		t.Run("invite "+tc.name, func(t *testing.T) {
			code, body := createInvite(aliceClient, "display-gw-a", tc.body)
			if code != tc.code || body["error"] != tc.errCode {
				t.Fatalf("create invite(%s) = %d %v, want %d %s", tc.body, code, body, tc.code, tc.errCode)
			}
		})
	}

	_, invitesBody := doJSON(t, aliceClient, http.MethodGet, base+"/v1/networks/display-gw-a/gateway-invites", "")
	invites := invitesBody["invites"].([]any)
	if len(invites) != 1 || invites[0].(map[string]any)["display_name"] != "Office Gateway" {
		t.Fatalf("invite list = %v", invitesBody)
	}

	sum := sha256.Sum256([]byte(plaintext))
	if _, err := env.st.RedeemGatewayInvite(ctx, sum[:], "gw-peer-a", time.Now()); err != nil {
		t.Fatalf("redeem invite: %v", err)
	}
	_, pendingBody := doJSON(t, aliceClient, http.MethodGet, base+"/v1/networks/display-gw-a/pending", "")
	pending := pendingBody["pending"].([]any)
	if len(pending) != 1 {
		t.Fatalf("pending after redeem = %v", pendingBody)
	}
	pendingRow := pending[0].(map[string]any)
	if pendingRow["peer_id"] != "gw-peer-a" || pendingRow["display_name"] != "Office Gateway" {
		t.Fatalf("pending display_name = %v", pendingRow)
	}

	now := time.Now().UTC()
	if _, err := env.st.PutNode(ctx, store.Node{
		PeerID: "gw-peer-a", NetworkUID: netA.UID,
		Addrs: []string{"/ip4/203.0.113.40/udp/4001/quic-v1"}, Version: "test", LastSeen: now,
	}); err != nil {
		t.Fatalf("PutNode: %v", err)
	}
	_, nodesBody := doJSON(t, aliceClient, http.MethodGet, base+"/v1/networks/display-gw-a/nodes", "")
	nodes, ok := nodesBody["nodes"].([]any)
	if !ok || len(nodes) != 1 {
		t.Fatalf("nodes = %v", nodesBody)
	}
	if nodes[0].(map[string]any)["display_name"] != "Office Gateway" {
		t.Fatalf("node display_name = %v", nodes[0])
	}

	rename := func(client *http.Client, network, peer, body string) (int, map[string]any) {
		return doJSON(t, client, http.MethodPut,
			base+"/v1/networks/"+network+"/gateways/"+peer+"/name", body)
	}
	if code, body := rename(memberClient, "display-gw-a", "gw-peer-a", `{"display_name":"HQ Gateway"}`); code != http.StatusForbidden {
		t.Fatalf("read-only member rename = %d %v", code, body)
	}
	if code, body := rename(bobClient, "display-gw-a", "gw-peer-a", `{"display_name":"HQ Gateway"}`); code != http.StatusNotFound {
		t.Fatalf("non-member rename = %d %v", code, body)
	}
	for _, tc := range []struct {
		name    string
		body    string
		code    int
		errCode string
	}{
		{name: "malformed", body: `{"display_name":`, code: http.StatusBadRequest, errCode: "invalid_json"},
		{name: "too long", body: `{"display_name":"` + strings.Repeat("b", 65) + `"}`, code: http.StatusBadRequest, errCode: "invalid_display_name"},
	} {
		t.Run("gateway "+tc.name, func(t *testing.T) {
			code, body := rename(aliceClient, "display-gw-a", "gw-peer-a", tc.body)
			if code != tc.code || body["error"] != tc.errCode {
				t.Fatalf("rename(%s) = %d %v, want %d %s", tc.body, code, body, tc.code, tc.errCode)
			}
		})
	}
	if code, body := rename(aliceClient, "display-gw-a", "gw-peer-a", `{"display_name":"HQ Gateway"}`); code != http.StatusOK ||
		body["display_name"] != "HQ Gateway" {
		t.Fatalf("owner rename = %d %v", code, body)
	}

	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "gw-peer-b", NetworkUID: netA.UID, FirstEnrolledAt: now}); err != nil {
		t.Fatal(err)
	}
	if code, body := rename(aliceClient, "display-gw-a", "gw-peer-b", `{"display_name":"hq gateway"}`); code != http.StatusConflict ||
		body["error"] != "display_name_conflict" {
		t.Fatalf("duplicate gateway name = %d %v", code, body)
	}
	if err := env.st.PutKnownPeer(ctx, store.KnownPeer{PeerID: "gw-peer-c", NetworkUID: netB.UID, FirstEnrolledAt: now}); err != nil {
		t.Fatal(err)
	}
	if code, body := rename(bobClient, "display-gw-b", "gw-peer-c", `{"display_name":"HQ Gateway"}`); code != http.StatusOK {
		t.Fatalf("cross-network gateway name = %d %v", code, body)
	}
	if code, body := rename(env.client, "display-gw-b", "gw-peer-b", `{"display_name":"wrong network"}`); code != http.StatusNotFound {
		t.Fatalf("wrong-network gateway rename = %d %v", code, body)
	}
	if code, body := rename(aliceClient, "display-gw-b", "gw-peer-c", `{"display_name":"x"}`); code != http.StatusNotFound {
		t.Fatalf("non-member cross-network rename = %d %v", code, body)
	}
	if code, body := rename(aliceClient, "display-gw-a", "gw-peer-missing", `{"display_name":"x"}`); code != http.StatusNotFound {
		t.Fatalf("missing gateway rename = %d %v", code, body)
	}

	if code, body := rename(aliceClient, "display-gw-a", "gw-peer-a", `{"display_name":""}`); code != http.StatusOK ||
		body["display_name"] != "" {
		t.Fatalf("clear gateway name = %d %v", code, body)
	}
	_, nodesBody = doJSON(t, aliceClient, http.MethodGet, base+"/v1/networks/display-gw-a/nodes", "")
	for _, raw := range nodesBody["nodes"].([]any) {
		row := raw.(map[string]any)
		if row["peer_id"] == "gw-peer-a" {
			if _, ok := row["display_name"]; ok {
				t.Fatalf("cleared gateway still has display_name: %v", row)
			}
		}
	}
	_, audit := doJSON(t, env.client, http.MethodGet, base+"/v1/audit?action=gateway.rename", "")
	events, ok := audit["events"].([]any)
	if !ok || len(events) == 0 {
		t.Fatalf("gateway.rename audit missing: %v", audit)
	}
}
