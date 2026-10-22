package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func runAuditVerifyWithConfig(t *testing.T, configPath string, args ...string) error {
	t.Helper()
	cmd := newAuditVerifyCmd(&configPath)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs(args)
	return cmd.Execute()
}

func runAuditVerify(t *testing.T, args ...string) error {
	t.Helper()
	return runAuditVerifyWithConfig(t, "", args...)
}

// TestAuditVerifyArgs 校验 CLI 参数矩阵（不连接数据库）与命令注册。
func TestAuditVerifyArgs(t *testing.T) {
	root := newRootCmd()
	if _, _, err := root.Find([]string{"audit", "verify"}); err != nil {
		t.Fatalf("audit verify not registered: %v", err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"all with scope", []string{"--all", "--scope", "team"}, "--all cannot be combined"},
		{"team without id", []string{"--scope", "team"}, "--id is required"},
		{"platform with id", []string{"--scope", "platform", "--id", "2"}, "only valid for --scope team"},
		{"missing scope", nil, "--scope (team|platform|account) or --all is required"},
		{"invalid scope", []string{"--scope", "bogus"}, "invalid --scope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runAuditVerify(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("args %v error = %v, want contains %q", tc.args, err, tc.want)
			}
		})
	}
}

// TestAuditVerifyCLIPostgres 是 CLI 端到端校验（需要 TELEPORTER_TEST_PG_DSN）：
// OK 退出 0；改行后定位断点并返回非零。
func TestAuditVerifyCLIPostgres(t *testing.T) {
	dsn := os.Getenv("TELEPORTER_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("set TELEPORTER_TEST_PG_DSN to run postgres CLI tests")
	}
	// 隔离 schema：go test 会并行运行包测试，避免与 store 包 TRUNCATE 竞争。
	baseDSN := dsn
	schema := fmt.Sprintf("tcenter_cli_audit_%d", time.Now().UnixNano())
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(context.Background(), "CREATE SCHEMA "+schema); err != nil {
		t.Skipf("cannot create isolated schema (skip): %v", err)
	}
	t.Cleanup(func() {
		// 测试函数的 defer（含 admin.Close）先执行，清理时重新连接。
		db, err := sql.Open("pgx", baseDSN)
		if err != nil {
			t.Logf("drop isolated test schema %s: %v", schema, err)
			return
		}
		defer db.Close()
		dropCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := db.ExecContext(dropCtx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
			t.Logf("drop isolated test schema %s: %v", schema, err)
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	dsn = u.String()

	ctx := context.Background()
	st, err := store.NewPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	teamID := uint64(time.Now().UnixNano()%1_000_000_000) + 1_000_000
	for i := 0; i < 3; i++ {
		if err := st.AppendAudit(ctx, store.AuditEvent{
			TeamID: teamID, Actor: "cli-test", Action: "ev",
		}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	_ = st.Close()

	cfgPath := filepath.Join(t.TempDir(), "tcenter.yaml")
	cfg := "tcenter:\n  identity_key: " + filepath.Join(t.TempDir(), "id.key") +
		"\n  store:\n    dsn: " + dsn + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAuditVerifyWithConfig(t, cfgPath, "--scope", "team", "--id", strconv.FormatUint(teamID, 10)); err != nil {
		t.Fatalf("verify OK chain = %v", err)
	}
	if err := runAuditVerifyWithConfig(t, cfgPath, "--scope", "account"); err != nil {
		t.Fatalf("verify account chain = %v", err)
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `
		UPDATE teleporter_audit SET action = 'tampered'
		WHERE scope = 'team' AND team_id = $1 AND chain_seq = 2`, teamID); err != nil {
		t.Fatal(err)
	}
	err = runAuditVerifyWithConfig(t, cfgPath, "--scope", "team", "--id", strconv.FormatUint(teamID, 10))
	if err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("tampered verify error = %v, want failure", err)
	}
	if err := runAuditVerifyWithConfig(t, cfgPath, "--all"); err == nil {
		t.Fatal("--all on tampered chain returned OK")
	}
}

// recoveryAuditFailStore 包装 store.Store，用于注入恢复审计写入失败。
type recoveryAuditFailStore struct {
	store.Store
	outboxErr   error
	directErr   error
	outboxCalls int
	directCalls int
}

func (s *recoveryAuditFailStore) AppendAuditOutbox(ctx context.Context, ev store.AuditEvent) error {
	s.outboxCalls++
	if s.outboxErr != nil {
		return s.outboxErr
	}
	return s.Store.AppendAuditOutbox(ctx, ev)
}

func (s *recoveryAuditFailStore) AppendAudit(ctx context.Context, ev store.AuditEvent) error {
	s.directCalls++
	if s.directErr != nil {
		return s.directErr
	}
	return s.Store.AppendAudit(ctx, ev)
}

func recoveryAuditEvent() store.AuditEvent {
	return store.AuditEvent{
		Actor:  "cli",
		Method: "cli",
		Action: "admin.reset_password",
		Target: "admin",
		Detail: map[string]any{"user_id": uint64(1)},
		Roles:  []string{"system"},
	}
}

// TestWriteRecoveryAudit 覆盖 CLI 恢复审计：outbox 写入并立即分发；outbox
// 失败回退直接追链；两者都失败返回错误（调用方以非零退出）。
func TestWriteRecoveryAudit(t *testing.T) {
	ctx := context.Background()

	t.Run("outbox written and processed immediately", func(t *testing.T) {
		st := store.NewMem()
		if err := writeRecoveryAudit(ctx, st, recoveryAuditEvent()); err != nil {
			t.Fatalf("writeRecoveryAudit = %v", err)
		}
		events, err := st.ListAuditRange(ctx, store.AuditRangeFilter{Scope: "account"})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Action != "admin.reset_password" || events[0].HashVersion != 1 {
			t.Fatalf("recovery audit events = %+v", events)
		}
		if n, err := st.ProcessAuditOutbox(ctx, 10); err != nil || n != 0 {
			t.Fatalf("outbox not drained: %d, %v", n, err)
		}
	})

	t.Run("outbox failure falls back to direct chain", func(t *testing.T) {
		mem := store.NewMem()
		fs := &recoveryAuditFailStore{Store: mem, outboxErr: errors.New("outbox down")}
		if err := writeRecoveryAudit(ctx, fs, recoveryAuditEvent()); err != nil {
			t.Fatalf("writeRecoveryAudit = %v", err)
		}
		if fs.outboxCalls != 1 || fs.directCalls != 1 {
			t.Fatalf("calls = outbox %d direct %d, want 1/1", fs.outboxCalls, fs.directCalls)
		}
		events, err := mem.ListAuditRange(ctx, store.AuditRangeFilter{Scope: "account"})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Action != "admin.reset_password" {
			t.Fatalf("fallback events = %+v", events)
		}
	})

	t.Run("both failures return non-nil error", func(t *testing.T) {
		mem := store.NewMem()
		fs := &recoveryAuditFailStore{
			Store:     mem,
			outboxErr: errors.New("outbox down"),
			directErr: errors.New("chain down"),
		}
		err := writeRecoveryAudit(ctx, fs, recoveryAuditEvent())
		if err == nil {
			t.Fatal("writeRecoveryAudit returned nil when both writes failed")
		}
		if !strings.Contains(err.Error(), "audit admin.reset_password") {
			t.Fatalf("error = %v, want audit action context", err)
		}
		if fs.outboxCalls != 1 || fs.directCalls != 1 {
			t.Fatalf("calls = outbox %d direct %d, want 1/1", fs.outboxCalls, fs.directCalls)
		}
		events, err2 := mem.ListAuditRange(ctx, store.AuditRangeFilter{Scope: "account"})
		if err2 != nil {
			t.Fatal(err2)
		}
		if len(events) != 0 {
			t.Fatalf("events despite failures = %+v", events)
		}
	})
}
