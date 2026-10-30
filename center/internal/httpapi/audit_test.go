package httpapi

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func httpGetBody(t *testing.T, client *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(raw)
}

func TestGlobalAuditQuery(t *testing.T) {
	env := newAuthedEnv(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for i := 0; i < 3; i++ {
		actor := "alice"
		if i == 2 {
			actor = "bob"
		}
		if err := env.st.AppendAudit(ctx, store.AuditEvent{
			Actor: actor, Roles: []string{"user"}, Method: "POST",
			Action: "test.ev", Target: "t", At: at.Add(time.Duration(i) * time.Minute),
			Detail: map[string]any{"i": i},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Anonymous 401; regular user 403; administrator 200.
	if code, _ := doJSON(t, newJarClient(t), http.MethodGet, env.srv.URL+"/v1/audit", ""); code != http.StatusUnauthorized {
		t.Fatalf("anonymous audit = %d, want 401", code)
	}
	user := mustCreateUser(t, env.st, "plain-user", store.UserRoleUser)
	userClient, _ := loginAs(t, env.srv, user.Username, testPassword)
	if code, body := doJSON(t, userClient, http.MethodGet, env.srv.URL+"/v1/audit", ""); code != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatalf("user audit = %d %v", code, body)
	}

	code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/audit?action=test.ev&limit=500", "")
	if code != http.StatusOK {
		t.Fatalf("audit = %d %v", code, body)
	}
	events := body["events"].([]any)
	if len(events) != 3 {
		t.Fatalf("events = %d", len(events))
	}
	var lastID float64
	for _, raw := range events {
		ev := raw.(map[string]any)
		if _, ok := ev["scope"]; ok {
			t.Fatalf("global audit must not expose scope: %v", ev)
		}
		if _, ok := ev["team_id"]; ok {
			t.Fatalf("global audit must not expose team_id: %v", ev)
		}
		id := ev["id"].(float64)
		if lastID != 0 && id >= lastID {
			t.Fatalf("events not descending: %v after %v", id, lastID)
		}
		lastID = id
		if ev["hash_version"] != float64(2) {
			t.Fatalf("hash_version = %v, want 2", ev["hash_version"])
		}
	}

	// actor/action filtering.
	_, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/audit?action=test.ev&actor=alice", "")
	if got := len(body["events"].([]any)); got != 2 {
		t.Fatalf("actor filter = %d", got)
	}
	_, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/audit?action=test.ev&actor=nobody", "")
	if got := len(body["events"].([]any)); got != 0 {
		t.Fatalf("unknown actor filter = %d", got)
	}

	// limit + before_id cursor pagination.
	_, body = doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/audit?action=test.ev&limit=2", "")
	page1 := body["events"].([]any)
	if len(page1) != 2 {
		t.Fatalf("page1 = %v", page1)
	}
	cursor, ok := body["next_before_id"].(float64)
	if !ok || cursor == 0 {
		t.Fatalf("next_before_id = %v", body["next_before_id"])
	}
	_, body = doJSON(t, env.client, http.MethodGet,
		env.srv.URL+"/v1/audit?action=test.ev&limit=2&before_id="+itoa(uint64(cursor)), "")
	page2 := body["events"].([]any)
	if len(page2) != 1 {
		t.Fatalf("page2 = %v", page2)
	}
	// Invalid pagination parameters.
	if code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/audit?limit=abc", ""); code != http.StatusBadRequest || body["error"] != "invalid_limit" {
		t.Fatalf("invalid limit = %d %v", code, body)
	}
	if code, body := doJSON(t, env.client, http.MethodGet, env.srv.URL+"/v1/audit?before_id=abc", ""); code != http.StatusBadRequest || body["error"] != "invalid_before_id" {
		t.Fatalf("invalid before_id = %d %v", code, body)
	}
}

func TestGlobalAuditExport(t *testing.T) {
	env := newAuthedEnv(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if err := env.st.AppendAudit(ctx, store.AuditEvent{
			Actor: "owner", Roles: []string{"user"}, Method: "POST",
			Action: "test.export.ev", Target: "t",
			At: at.Add(time.Duration(i) * time.Minute), Detail: map[string]any{"i": i},
		}); err != nil {
			t.Fatal(err)
		}
	}

	base := env.srv.URL + "/v1/audit/export"
	resp, body := httpGetBody(t, env.client, base+"?format=jsonl")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("jsonl export = %d %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "ndjson") {
		t.Fatalf("jsonl content-type = %q", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") ||
		!strings.Contains(cd, "teleporter-audit-") {
		t.Fatalf("content-disposition = %q", cd)
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) < 3 { // 2 test events + the export's own audit
		t.Fatalf("jsonl lines = %d: %s", len(lines), body)
	}
	var lastID uint64
	foundExportAudit := false
	for _, line := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("jsonl line: %v: %s", err, line)
		}
		id := uint64(ev["id"].(float64))
		if id <= lastID {
			t.Fatalf("jsonl not ascending: %d after %d", id, lastID)
		}
		lastID = id
		if ev["hash_version"] != float64(2) {
			t.Fatalf("jsonl hash_version = %v", ev["hash_version"])
		}
		if _, ok := ev["hash"]; !ok {
			t.Fatalf("jsonl missing hash: %v", ev)
		}
		if _, ok := ev["scope"]; ok {
			t.Fatalf("jsonl must not expose scope: %v", ev)
		}
		if _, ok := ev["team_id"]; ok {
			t.Fatalf("jsonl must not expose team_id: %v", ev)
		}
		if ev["action"] == "audit.export" {
			foundExportAudit = true
		}
	}
	if !foundExportAudit {
		t.Fatal("export did not audit itself")
	}
	if breaks, err := env.st.VerifyAudit(ctx); err != nil || len(breaks) != 0 {
		t.Fatalf("verify after export = %+v, %v", breaks, err)
	}

	resp, body = httpGetBody(t, env.client, base+"?format=csv")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("csv export = %d %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Fatalf("csv content-type = %q", ct)
	}
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v\n%s", err, body)
	}
	if len(records) < 4 {
		t.Fatalf("csv records = %d", len(records))
	}
	wantHeader := []string{"id", "at", "actor_user_id", "actor", "roles",
		"method", "action", "target", "detail", "ip", "chain_seq", "hash_version", "prev_hash", "hash"}
	if len(records[0]) != len(wantHeader) {
		t.Fatalf("csv header = %v", records[0])
	}
	for i, h := range wantHeader {
		if records[0][i] != h {
			t.Fatalf("csv header[%d] = %q, want %q", i, records[0][i], h)
		}
	}
	if records[1][11] != "2" || len(records[1][13]) != 64 {
		t.Fatalf("csv chain columns = %v", records[1])
	}

	// Time filtering: from later than all existing events → 0 rows.
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	resp, body = httpGetBody(t, env.client, base+"?format=jsonl&from="+future)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "" {
		t.Fatalf("future filter = %d %q", resp.StatusCode, body)
	}
	// Invalid format/from.
	if code, _ := doJSON(t, env.client, http.MethodGet, base+"?format=xml", ""); code != http.StatusBadRequest {
		t.Fatalf("invalid format = %d", code)
	}
	if code, _ := doJSON(t, env.client, http.MethodGet, base+"?format=jsonl&from=bogus", ""); code != http.StatusBadRequest {
		t.Fatalf("invalid from = %d", code)
	}

	// Permissions: regular user 403; anonymous 401.
	user := mustCreateUser(t, env.st, "audit-viewer", store.UserRoleUser)
	viewerClient, _ := loginAs(t, env.srv, user.Username, testPassword)
	if resp, _ := httpGetBody(t, viewerClient, base+"?format=jsonl"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user export = %d, want 403", resp.StatusCode)
	}
	if resp, _ := httpGetBody(t, newJarClient(t), base+"?format=jsonl"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous export = %d, want 401", resp.StatusCode)
	}
}

// auditFailStore wraps store.Store to inject outbox/direct-chain write failures.
type auditFailStore struct {
	store.Store
	outboxErr   error
	directErr   error
	outboxCalls int
	directCalls int
}

func (s *auditFailStore) AppendAuditOutbox(ctx context.Context, ev store.AuditEvent) error {
	s.outboxCalls++
	if s.outboxErr != nil {
		return s.outboxErr
	}
	return s.Store.AppendAuditOutbox(ctx, ev)
}

func (s *auditFailStore) AppendAudit(ctx context.Context, ev store.AuditEvent) error {
	s.directCalls++
	if s.directErr != nil {
		return s.directErr
	}
	return s.Store.AppendAudit(ctx, ev)
}

func TestCriticalAuditOutboxFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("outbox failure falls back to direct chain", func(t *testing.T) {
		mem := store.NewMem()
		fs := &auditFailStore{Store: mem, outboxErr: errors.New("outbox down")}
		a, err := newAuthState(AuthConfig{}, fs, discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		a.appendAudit(ctx, store.AuditEvent{
			Actor: "op", Action: "network.delete", Target: "network:7",
		})
		if fs.outboxCalls != 1 || fs.directCalls != 1 {
			t.Fatalf("calls = outbox %d direct %d, want 1/1", fs.outboxCalls, fs.directCalls)
		}
		events, err := mem.ListAuditRange(ctx, store.AuditRangeFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Action != "network.delete" {
			t.Fatalf("fallback events = %+v", events)
		}
		if events[0].HashVersion != 2 || events[0].Hash == nil {
			t.Fatalf("fallback event not chained: %+v", events[0])
		}
	})

	t.Run("both failures log error and do not panic", func(t *testing.T) {
		mem := store.NewMem()
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, nil))
		fs := &auditFailStore{
			Store:     mem,
			outboxErr: errors.New("outbox down"),
			directErr: errors.New("chain down"),
		}
		a, err := newAuthState(AuthConfig{}, fs, log)
		if err != nil {
			t.Fatal(err)
		}
		a.appendAudit(ctx, store.AuditEvent{
			Actor: "op", Action: "network.delete", Target: "network:8",
		})
		if fs.outboxCalls != 1 || fs.directCalls != 1 {
			t.Fatalf("calls = outbox %d direct %d, want 1/1", fs.outboxCalls, fs.directCalls)
		}
		events, err := mem.ListAuditRange(ctx, store.AuditRangeFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 0 {
			t.Fatalf("events with both failures = %+v", events)
		}
		if !strings.Contains(buf.String(), "audit event lost") {
			t.Fatalf("missing lost-audit error log: %s", buf.String())
		}
	})
}

func TestCriticalAuditClassification(t *testing.T) {
	critical := []string{
		"network.create", "network.delete", "network.config",
		"member.add", "member.remove",
		"user.create", "user.disable", "user.enable", "user.role",
		"user.reset_password", "admin.reset_password", "admin.ensure_admin",
		"node.revoke", "relay.config",
		"gateway_invite.create", "gateway_invite.revoke", "gateway_invite.redeem",
		"password.change", "password.reset",
	}
	for _, action := range critical {
		if !criticalAuditAction(action) {
			t.Errorf("action %q should be critical", action)
		}
	}
	bestEffort := []string{
		"login.success", "login.failure", "audit.export", "node.config",
	}
	for _, action := range bestEffort {
		if criticalAuditAction(action) {
			t.Errorf("action %q should stay best-effort", action)
		}
	}
}

func TestClientIPValidatesForwardedFor(t *testing.T) {
	cases := []struct {
		name string
		xff  string
		want string
	}{
		{"last hop valid", "203.0.113.9, 198.51.100.7, 10.0.0.5", "10.0.0.5"},
		{"spaces trimmed", " 203.0.113.9 ,  198.51.100.7 ", "198.51.100.7"},
		{"ipv6 valid", "2001:db8::1", "2001:db8::1"},
		{"invalid falls back", "203.0.113.9, not-an-ip", "192.0.2.10"},
		{"empty last falls back", "203.0.113.9, ", "192.0.2.10"},
		{"missing header falls back", "", "192.0.2.10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://tcenter/v1/healthz", nil)
			r.RemoteAddr = "192.0.2.10:54321"
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := clientIP(r); got != tc.want {
				t.Fatalf("clientIP(%q) = %q, want %q", tc.xff, got, tc.want)
			}
		})
	}
}

func TestAuditExportCSVSanitizesCells(t *testing.T) {
	env := newAuthedEnv(t)
	if err := env.st.AppendAudit(context.Background(), store.AuditEvent{
		Actor:  `=HYPERLINK("http://evil")`,
		Roles:  []string{"user"},
		Method: "POST",
		Action: "@SUM(1+1)",
		Target: "+cmd|' /C calc'!A0",
		Detail: map[string]any{"note": "plain"},
		IP:     "-127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	_, body := httpGetBody(t, env.client, env.srv.URL+"/v1/audit/export?format=csv")
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v\n%s", err, body)
	}
	var found []string
	for _, rec := range records[1:] {
		if rec[6] == "'@SUM(1+1)" {
			found = rec
			break
		}
	}
	if found == nil {
		t.Fatalf("sanitized event not found in csv:\n%s", body)
	}
	if got, want := found[3], `'=HYPERLINK("http://evil")`; got != want {
		t.Fatalf("actor cell = %q, want %q", got, want)
	}
	if got, want := found[7], "'+cmd|' /C calc'!A0"; got != want {
		t.Fatalf("target cell = %q, want %q", got, want)
	}
	if got, want := found[9], "'-127.0.0.1"; got != want {
		t.Fatalf("ip cell = %q, want %q", got, want)
	}
}

func TestAuditExportTruncationBoundary(t *testing.T) {
	oldMax := auditExportMaxRows
	auditExportMaxRows = 3
	defer func() { auditExportMaxRows = oldMax }()

	appendEvents := func(t *testing.T, env *authedEnv, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if err := env.st.AppendAudit(context.Background(), store.AuditEvent{
				Actor: "owner", Roles: []string{"user"},
				Method: "POST", Action: "test.boundary", Target: "t",
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	exportCSV := func(t *testing.T, env *authedEnv) (*http.Response, [][]string) {
		t.Helper()
		resp, body := httpGetBody(t, env.client, env.srv.URL+"/v1/audit/export?format=csv")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("export = %d %s", resp.StatusCode, body)
		}
		records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
		if err != nil {
			t.Fatalf("parse csv: %v\n%s", err, body)
		}
		return resp, records
	}

	t.Run("exactly max rows is not truncated", func(t *testing.T) {
		env := newAuthedEnv(t)
		// 1 login audit + 1 test event + the export's own audit = exactly 3 (the cap).
		appendEvents(t, env, 1)
		resp, records := exportCSV(t, env)
		if got := resp.Header.Get("X-Audit-Truncated"); got != "" {
			t.Fatalf("X-Audit-Truncated = %q, want empty", got)
		}
		if got := resp.Trailer.Get("X-Teleporter-Export-Truncated"); got != "" {
			t.Fatalf("trailer truncated = %q, want empty", got)
		}
		if len(records) != 4 { // header + 3 rows
			t.Fatalf("csv rows = %d, want 4:\n%v", len(records), records)
		}
	})

	t.Run("extra row sets header and trailer", func(t *testing.T) {
		env := newAuthedEnv(t)
		// 1 login audit + 2 test events + the export's own audit = 4 > the cap.
		appendEvents(t, env, 2)
		resp, records := exportCSV(t, env)
		if got := resp.Header.Get("X-Audit-Truncated"); got != "true" {
			t.Fatalf("X-Audit-Truncated = %q, want true", got)
		}
		if got := resp.Trailer.Get("X-Teleporter-Export-Truncated"); got != "true" {
			t.Fatalf("trailer truncated = %q, want true", got)
		}
		if len(records) != 4 { // header + 3 rows at the cap
			t.Fatalf("csv rows = %d, want 4:\n%v", len(records), records)
		}
	})
}
