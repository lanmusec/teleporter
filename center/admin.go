package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/app"
	"github.com/lanmusec/teleporter/center/internal/sharedstate"
	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/shared/logging"
)

// 恢复 CLI 仅限本机/离线执行：需要 store.dsn 指向与 tcenter 相同的数据库。
// memory 会话后端的在线 tcenter 进程内会话无法由 CLI 修改；执行后请重启
// tcenter。redis 共享后端（HA）会直接撤销该用户全部会话。

const recoveryPreamble = `Offline recovery command (run on the tcenter host with the same config/DSN).
Back up PostgreSQL first. With session_backend=memory, restart tcenter afterwards to
invalidate in-memory sessions; with redis, shared sessions are revoked automatically.
`

func newAdminCmd(configPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Offline recovery commands (reset password, restore admin role)",
		Long:  recoveryPreamble,
	}
	cmd.AddCommand(
		newResetPasswordCmd(configPath),
		newEnsureAdminCmd(configPath),
	)
	return cmd
}

func loadRecoveryConfig(path string) (*app.Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("--config is required")
	}
	cfg, err := app.LoadFile(path)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Store.DSN == "" {
		return nil, errors.New("store.dsn is required for admin recovery commands")
	}
	return cfg, nil
}

func openRecoveryStore(ctx context.Context, cfg *app.Config) (store.Store, func(), error) {
	st, err := store.NewPostgres(ctx, cfg.Store.DSN)
	if err != nil {
		return nil, nil, fmt.Errorf("open postgres: %w", err)
	}
	return st, func() { _ = st.Close() }, nil
}

func resolveUser(ctx context.Context, st store.Store, raw string) (store.User, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return store.User{}, errors.New("--user is required")
	}
	if id, err := strconv.ParseUint(raw, 10, 64); err == nil {
		return st.GetUserByID(ctx, id)
	}
	return st.GetUserByUsername(ctx, raw)
}

// revokeRecoveredUserSessions 在 redis 共享后端下撤销用户全部会话；memory
// 后端无共享会话（仍须重启 tcenter）。Redis 不可用时返回错误：修改已完成但
// 会话未撤销，须修复 Redis 后重试。
func revokeRecoveredUserSessions(ctx context.Context, cfg *app.Config, userID uint64) (bool, error) {
	if strings.TrimSpace(cfg.SessionBackend) != "redis" {
		return false, nil
	}
	rs, err := sharedstate.NewRedisSessionStoreFromConfig(ctx, cfg.Redis)
	if err != nil {
		return true, fmt.Errorf("revoke shared sessions: %w", err)
	}
	defer func() { _ = rs.Close(ctx) }()
	if err := rs.DeleteByUser(ctx, userID, ""); err != nil {
		return true, fmt.Errorf("revoke shared sessions: %w", err)
	}
	return true, nil
}

func newResetPasswordCmd(configPath *string) *cobra.Command {
	var user, password string
	cmd := &cobra.Command{
		Use:   "reset-password",
		Short: "Reset a user's password (sets must_change_password, revokes shared sessions)",
		Long: recoveryPreamble + `
Examples:
  tcenter admin reset-password -c /etc/teleporter/tcenter.yaml --user admin
  tcenter admin reset-password -c ... --user admin --password 'new-secret-123'

If --password is omitted, the password is read from stdin. The new password is
validated (8–72 bytes), stored as bcrypt(cost 10), and must_change_password is set.
`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRecoveryConfig(*configPath)
			if err != nil {
				return err
			}
			pw := password
			if pw == "" {
				pw, err = readPassword()
				if err != nil {
					return err
				}
			}
			if len(pw) < 8 || len(pw) > 72 {
				return errors.New("password must be 8–72 bytes")
			}
			ctx, stop := signalContext(cmd.Context())
			defer stop()
			st, closeStore, err := openRecoveryStore(ctx, cfg)
			if err != nil {
				return err
			}
			defer closeStore()
			u, err := resolveUser(ctx, st, user)
			if err != nil {
				return fmt.Errorf("user %q: %w", user, err)
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
			if err != nil {
				return err
			}
			if err := st.SetUserPasswordHash(ctx, u.ID, string(hash)); err != nil {
				return err
			}
			if err := st.SetUserMustChangePassword(ctx, u.ID, true); err != nil {
				return err
			}
			auditErr := writeRecoveryAudit(ctx, st, store.AuditEvent{
				Actor:  "cli",
				Method: "cli",
				Action: "admin.reset_password",
				Target: u.Username,
				Detail: map[string]any{"user_id": u.ID, "must_change_password": true},
				Roles:  []string{"system"},
			})
			fmt.Printf("password reset for %s (id=%d); must_change_password=true\n", u.Username, u.ID)
			shared, err := revokeRecoveredUserSessions(ctx, cfg, u.ID)
			if err != nil {
				return errors.Join(auditErr, err)
			}
			if shared {
				fmt.Println("revoked all shared (redis) sessions")
			} else {
				fmt.Println("restart tcenter to invalidate existing sessions")
			}
			log := recoveryLog()
			if err := app.ValidateStartupState(ctx, st, log); err != nil {
				return errors.Join(auditErr, err)
			}
			return auditErr
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "username or user id")
	cmd.Flags().StringVar(&password, "password", "", "new password (omit to read from stdin)")
	return cmd
}

func newEnsureAdminCmd(configPath *string) *cobra.Command {
	var user string
	cmd := &cobra.Command{
		Use:   "ensure-admin",
		Short: "Enable a user and grant the global admin role (break-glass)",
		Long: recoveryPreamble + `
Examples:
  tcenter admin ensure-admin -c /etc/teleporter/tcenter.yaml --user admin
  tcenter admin ensure-admin -c ... --user 1
`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRecoveryConfig(*configPath)
			if err != nil {
				return err
			}
			ctx, stop := signalContext(cmd.Context())
			defer stop()
			st, closeStore, err := openRecoveryStore(ctx, cfg)
			if err != nil {
				return err
			}
			defer closeStore()
			u, err := resolveUser(ctx, st, user)
			if err != nil {
				return fmt.Errorf("user %q: %w", user, err)
			}
			if u.Disabled {
				if err := st.SetUserDisabled(ctx, u.ID, false); err != nil {
					return err
				}
				fmt.Printf("user %s (id=%d) re-enabled\n", u.Username, u.ID)
			}
			if u.Role != "admin" {
				if err := st.SetUserRole(ctx, u.ID, "admin"); err != nil {
					return err
				}
				fmt.Printf("user %s (id=%d) role=admin\n", u.Username, u.ID)
			}
			auditErr := writeRecoveryAudit(ctx, st, store.AuditEvent{
				ActorUserID: u.ID,
				Actor:       "cli",
				Method:      "cli",
				Action:      "admin.ensure_admin",
				Target:      u.Username,
				Detail:      map[string]any{"user_id": u.ID, "username": u.Username},
				Roles:       []string{"system"},
			})
			if err := app.ValidateStartupState(ctx, st, recoveryLog()); err != nil {
				return errors.Join(auditErr, err)
			}
			return auditErr
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "username or user id")
	return cmd
}

// readPassword 从 stdin 读取一行密码（离线 CLI；无终端回显控制）。
func readPassword() (string, error) {
	fmt.Fprint(os.Stderr, "New password (input visible): ")
	r := bufio.NewReader(io.LimitReader(os.Stdin, 4096))
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		return "", errors.New("empty password")
	}
	return pw, nil
}

func recoveryLog() *slog.Logger {
	log, err := logging.New("warn")
	if err != nil || log == nil {
		return slog.Default()
	}
	return log
}

// writeRecoveryAudit 持久化恢复操作审计（关键动作）：先写 outbox 并立即尝试
// 分发，确保恢复动作不被静默丢审计。outbox 写入失败时回退一次直接追链；
// 两者都失败属于不可恢复的审计丢失，打印错误并返回非零。
func writeRecoveryAudit(ctx context.Context, st store.Store, ev store.AuditEvent) error {
	log := recoveryLog()
	if err := st.AppendAuditOutbox(ctx, ev); err != nil {
		fmt.Fprintf(os.Stderr, "audit outbox write failed (%s): %v; trying direct chain\n", ev.Action, err)
		if derr := st.AppendAudit(ctx, ev); derr != nil {
			fmt.Fprintf(os.Stderr, "ERROR: audit write failed for %s (outbox: %v; direct: %v); "+
				"recovery action was applied but is not durably audited\n", ev.Action, err, derr)
			return fmt.Errorf("audit %s: outbox: %v; direct: %v", ev.Action, err, derr)
		}
		log.Warn("recovery audit outbox failed; wrote direct chain", "action", ev.Action, "err", err)
		return nil
	}
	if _, err := st.ProcessAuditOutbox(ctx, 100); err != nil {
		log.Warn("process recovery audit outbox (event remains pending for retry)",
			"action", ev.Action, "err", err)
	}
	return nil
}

// signalContext 让恢复命令可被 Ctrl-C/SIGTERM 中断。
func signalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}
