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

// TestTeamAuditExport 覆盖 jsonl/csv、链字段、时间过滤、导出自身审计与权限。
func TestTeamAuditExport(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	ctx := context.Background()
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if err := env.st.AppendAudit(ctx, store.AuditEvent{
			TeamID: env.team.ID, Actor: "owner", Roles: []string{"owner"},
			Method: "POST", Action: "test.export.ev", Target: "t",
			At: at.Add(time.Duration(i) * time.Minute), Detail: map[string]any{"i": i},
		}); err != nil {
			t.Fatal(err)
		}
	}

	base := env.srv.URL + "/v1/teams/" + itoa(env.team.ID) + "/audit/export"
	resp, body := httpGetBody(t, env.client, base+"?format=jsonl")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("jsonl export = %d %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "ndjson") {
		t.Fatalf("jsonl content-type = %q", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") ||
		!strings.Contains(cd, "teleporter-audit-team-") {
		t.Fatalf("content-disposition = %q", cd)
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) < 3 { // 2 条测试事件 + 导出自身审计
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
		if _, ok := ev["hash_version"]; !ok {
			t.Fatalf("jsonl missing hash_version: %v", ev)
		}
		if _, ok := ev["hash"]; !ok {
			t.Fatalf("chained jsonl missing hash: %v", ev)
		}
		if ev["scope"] != "team" || uint64(ev["team_id"].(float64)) != env.team.ID {
			t.Fatalf("jsonl scope/team = %v", ev)
		}
		if ev["action"] == "audit.export" {
			foundExportAudit = true
		}
	}
	if !foundExportAudit {
		t.Fatal("export did not audit itself")
	}
	if breaks, err := env.st.VerifyAll(ctx); err != nil || len(breaks) != 0 {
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
	wantHeader := []string{"id", "at", "scope", "scope_id", "team_id", "actor_user_id", "actor", "roles",
		"method", "action", "target", "detail", "ip", "chain_seq", "hash_version", "prev_hash", "hash"}
	for i, h := range wantHeader {
		if records[0][i] != h {
			t.Fatalf("csv header[%d] = %q, want %q", i, records[0][i], h)
		}
	}
	if records[1][14] != "1" || len(records[1][16]) != 64 {
		t.Fatalf("csv chain columns = %v", records[1])
	}

	// 时间过滤：from 晚于所有已有事件 → 0 行（导出自身审计也早于 from）。
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	resp, body = httpGetBody(t, env.client, base+"?format=jsonl&from="+future)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "" {
		t.Fatalf("future filter = %d %q", resp.StatusCode, body)
	}
	// 非法 format/from。
	code, _ := doJSON(t, env.client, http.MethodGet, base+"?format=xml", "")
	if code != http.StatusBadRequest {
		t.Fatalf("invalid format = %d", code)
	}
	code, _ = doJSON(t, env.client, http.MethodGet, base+"?format=jsonl&from=bogus", "")
	if code != http.StatusBadRequest {
		t.Fatalf("invalid from = %d", code)
	}

	// admin 可导出；viewer 403；未登录 401。
	adminUser := mustCreateUser(t, env.st, "audit-admin", "audit-admin@example.com", true)
	if err := env.st.AddTeamMember(ctx, env.team.ID, adminUser.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	adminClient, _ := loginAs(t, env.srv, "audit-admin", testPassword)
	if resp, body := httpGetBody(t, adminClient, base+"?format=jsonl"); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin export = %d %s", resp.StatusCode, body)
	}
	viewer := mustCreateUser(t, env.st, "audit-viewer", "audit-viewer@example.com", true)
	if err := env.st.AddTeamMember(ctx, env.team.ID, viewer.ID, store.RoleViewer); err != nil {
		t.Fatal(err)
	}
	viewerClient, _ := loginAs(t, env.srv, "audit-viewer", testPassword)
	if resp, _ := httpGetBody(t, viewerClient, base+"?format=jsonl"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer export = %d, want 403", resp.StatusCode)
	}
	if resp, _ := httpGetBody(t, newJarClient(t), base+"?format=jsonl"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous export = %d, want 401", resp.StatusCode)
	}
}

// TestPlatformAuditExport 覆盖 step-up 要求、平台导出与 scope/team 过滤。
func TestPlatformAuditExport(t *testing.T) {
	env := newPlatformEnv(t)
	base := env.srv.URL + "/v1/platform/audit/export"
	// 未 step-up → 403。
	if code, body := doJSON(t, env.client, http.MethodGet, base+"?format=jsonl", ""); code != http.StatusForbidden {
		t.Fatalf("platform export without step-up = %d %v", code, body)
	}
	platformReady(t, env)
	ctx := context.Background()
	if err := env.st.AppendAudit(ctx, store.AuditEvent{
		Scope: "platform", Actor: "admin", Roles: []string{"platform_admin"},
		Action: "platform.test.export", Target: "x",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.st.AppendAudit(ctx, store.AuditEvent{
		TeamID: env.team.ID, Actor: "admin", Roles: []string{"owner"},
		Action: "team.test.export", Target: "x",
	}); err != nil {
		t.Fatal(err)
	}
	resp, body := httpGetBody(t, env.client, base+"?format=csv&scope=platform")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("platform export = %d %s", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "teleporter-audit-platform-") {
		t.Fatalf("platform content-disposition = %q", cd)
	}
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse platform csv: %v", err)
	}
	seen := map[string]bool{}
	for _, rec := range records[1:] {
		seen[rec[9]] = true // action 列
		if rec[2] != "platform" {
			t.Fatalf("scope filter leaked row: %v", rec)
		}
	}
	if !seen["platform.test.export"] {
		t.Fatalf("platform export missing event: %v", records)
	}
	if seen["team.test.export"] {
		t.Fatalf("platform scope filter included team event: %v", records)
	}

	// team_id 过滤导出团队审计。
	resp, body = httpGetBody(t, env.client, base+"?format=jsonl&team_id="+itoa(env.team.ID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("team_id export = %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "team.test.export") {
		t.Fatalf("team_id export missing team event: %s", body)
	}
	if strings.Contains(body, "platform.test.export") {
		t.Fatalf("team_id export leaked platform event: %s", body)
	}

	// 导出自身审计（platform.audit.export，非关键直接追链）。
	events, err := env.st.ListAudit(ctx, store.AuditFilter{Scope: "platform", Action: "platform.audit.export"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("platform export not audited")
	}
	if breaks, err := env.st.VerifyAll(ctx); err != nil || len(breaks) != 0 {
		t.Fatalf("verify after platform export = %+v, %v", breaks, err)
	}
}

// auditFailStore 包装 store.Store，用于注入 outbox/直链写入失败。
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

// TestCriticalAuditOutboxFallback 覆盖关键审计 outbox 写失败时的单次直链回退，
// 以及两者均失败时记录 error（不静默）的行为。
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
			TeamID: 7, Actor: "op", Action: "team.delete", Target: "team:7",
		})
		if fs.outboxCalls != 1 || fs.directCalls != 1 {
			t.Fatalf("calls = outbox %d direct %d, want 1/1", fs.outboxCalls, fs.directCalls)
		}
		events, err := mem.ListAuditRange(ctx, store.AuditRangeFilter{Scope: "team", TeamID: 7})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Action != "team.delete" {
			t.Fatalf("fallback events = %+v", events)
		}
		if events[0].HashVersion != 1 || events[0].Hash == nil {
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
			TeamID: 8, Actor: "op", Action: "team.delete", Target: "team:8",
		})
		if fs.outboxCalls != 1 || fs.directCalls != 1 {
			t.Fatalf("calls = outbox %d direct %d, want 1/1", fs.outboxCalls, fs.directCalls)
		}
		events, err := mem.ListAuditRange(ctx, store.AuditRangeFilter{Scope: "team", TeamID: 8})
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

// TestCriticalAuditClassification 覆盖关键动作分类：写/凭据/生命周期为关键，
// 登录/注册/验证/读取/导出保持 best-effort。
func TestCriticalAuditClassification(t *testing.T) {
	critical := []string{
		"platform.step_up", "platform.step_up_failure", "platform.team.suspend",
		"peering.request", "peering.accept", "peering.revoke",
		"team.create", "team.update", "team.delete", "team.transfer_owner",
		"invite.create", "invite.revoke", "invite.accept",
		"member.role", "member.remove", "member.leave",
		"user.create", "user.disable", "user.enable", "user.reset_password", "user.totp_reset",
		"node.revoke",
		"network.create", "network.delete", "network.config",
		"acl.put", "acl.delete", "acl.trust",
		"totp.enable", "totp.disable", "totp.reset",
		"token.create", "api_token.create", "api_token.delete",
		"password.reset", "password.change",
		"enroll_token.create", "enroll_token.delete",
		"admin.reset_password", "admin.reset_totp", "admin.ensure_owner",
	}
	for _, action := range critical {
		if !criticalAuditAction(action) {
			t.Errorf("action %q should be critical", action)
		}
	}
	bestEffort := []string{
		"login.success", "login.failure", "auth.signup", "auth.verify_email",
		"audit.export", "totp.setup", "node.config", "node.key",
		"network.vnet_placement", "oidc.provision",
	}
	for _, action := range bestEffort {
		if criticalAuditAction(action) {
			t.Errorf("action %q should stay best-effort", action)
		}
	}
}

// TestClientIPValidatesForwardedFor 覆盖 XFF 最右值必须是合法 IP，非法时回退
// RemoteAddr（保留最后跳语义）。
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

// TestAuditExportCSVSanitizesCells 覆盖 CSV 公式注入中和：以 = + - @/tab/CR
// 开头的字符串单元格前置单引号。
func TestAuditExportCSVSanitizesCells(t *testing.T) {
	env := newAuthedEnv(t, ModeSaaS)
	ctx := context.Background()
	if err := env.st.AppendAudit(ctx, store.AuditEvent{
		TeamID: env.team.ID,
		Actor:  `=HYPERLINK("http://evil")`,
		Roles:  []string{"owner"},
		Method: "POST",
		Action: "@SUM(1+1)",
		Target: "+cmd|' /C calc'!A0",
		Detail: map[string]any{"note": "plain"},
		IP:     "-127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}
	base := env.srv.URL + "/v1/teams/" + itoa(env.team.ID) + "/audit/export"
	_, body := httpGetBody(t, env.client, base+"?format=csv")
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v\n%s", err, body)
	}
	var found []string
	for _, rec := range records[1:] {
		if rec[9] == "'@SUM(1+1)" {
			found = rec
			break
		}
	}
	if found == nil {
		t.Fatalf("sanitized event not found in csv:\n%s", body)
	}
	if got, want := found[6], `'=HYPERLINK("http://evil")`; got != want {
		t.Fatalf("actor cell = %q, want %q", got, want)
	}
	if got, want := found[10], "'+cmd|' /C calc'!A0"; got != want {
		t.Fatalf("target cell = %q, want %q", got, want)
	}
	if got, want := found[12], "'-127.0.0.1"; got != want {
		t.Fatalf("ip cell = %q, want %q", got, want)
	}
}

// TestAuditExportTruncationBoundary 覆盖导出上限边界：恰好上限不标记截断，
// 超出一行时在响应头标记 X-Audit-Truncated 并保留 Trailer。
func TestAuditExportTruncationBoundary(t *testing.T) {
	oldMax := auditExportMaxRows
	auditExportMaxRows = 3
	defer func() { auditExportMaxRows = oldMax }()

	appendEvents := func(t *testing.T, env *authedEnv, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if err := env.st.AppendAudit(context.Background(), store.AuditEvent{
				TeamID: env.team.ID, Actor: "owner", Roles: []string{"owner"},
				Method: "POST", Action: "test.boundary", Target: "t",
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	exportCSV := func(t *testing.T, env *authedEnv) (*http.Response, [][]string) {
		t.Helper()
		base := env.srv.URL + "/v1/teams/" + itoa(env.team.ID) + "/audit/export"
		resp, body := httpGetBody(t, env.client, base+"?format=csv")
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
		env := newAuthedEnv(t, ModeSaaS)
		// 2 条测试事件 + 导出自身审计 = 恰好 3（上限）。
		appendEvents(t, env, 2)
		resp, records := exportCSV(t, env)
		if got := resp.Header.Get("X-Audit-Truncated"); got != "" {
			t.Fatalf("X-Audit-Truncated = %q, want empty", got)
		}
		if got := resp.Trailer.Get("X-Teleporter-Export-Truncated"); got != "" {
			t.Fatalf("trailer truncated = %q, want empty", got)
		}
		if len(records) != 4 { // header + 3 行
			t.Fatalf("csv rows = %d, want 4:\n%v", len(records), records)
		}
	})

	t.Run("extra row sets header and trailer", func(t *testing.T) {
		env := newAuthedEnv(t, ModeSaaS)
		// 3 条测试事件 + 导出自身审计 = 4 > 上限。
		appendEvents(t, env, 3)
		resp, records := exportCSV(t, env)
		if got := resp.Header.Get("X-Audit-Truncated"); got != "true" {
			t.Fatalf("X-Audit-Truncated = %q, want true", got)
		}
		if got := resp.Trailer.Get("X-Teleporter-Export-Truncated"); got != "true" {
			t.Fatalf("trailer truncated = %q, want true", got)
		}
		if len(records) != 4 { // header + 上限 3 行
			t.Fatalf("csv rows = %d, want 4:\n%v", len(records), records)
		}
	})
}
