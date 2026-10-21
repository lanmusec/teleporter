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
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/bcrypt"

	"github.com/njarr/overlink/internal/logging"
	"github.com/njarr/overlink/internal/registry"
	"github.com/njarr/overlink/internal/registry/sharedstate"
	"github.com/njarr/overlink/internal/registry/store"
)

// 恢复 CLI 仅限本机/离线执行：需要 store.dsn 指向与 olreg 相同的数据库。
// memory 会话后端的在线 olreg 进程内会话无法由 CLI 修改；执行后请重启
// olreg。redis 共享后端（HA）会在重置密码/TOTP 时直接撤销该用户全部会话。
// 设计见 docs/user-auth-integration-design.md §8.1。

const recoveryPreamble = `Offline recovery command (run on the olreg host with the same config/DSN).
Back up PostgreSQL first. With session_backend=memory, restart olreg afterwards to
invalidate in-memory sessions; with redis, shared sessions are revoked automatically.
`

func newAdminCmd(configPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Offline recovery commands (reset password/TOTP, repair team owner)",
		Long:  recoveryPreamble,
	}
	cmd.AddCommand(
		newResetPasswordCmd(configPath),
		newResetTOTPCmd(configPath),
		newEnsureOwnerCmd(configPath),
	)
	return cmd
}

func loadRecoveryConfig(path string) (*registry.Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("--config is required")
	}
	cfg, err := registry.LoadFile(path)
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

func openRecoveryStore(ctx context.Context, cfg *registry.Config) (store.Store, func(), error) {
	st, err := store.NewPostgres(ctx, cfg.Store.DSN)
	if err != nil {
		return nil, nil, fmt.Errorf("open postgres: %w", err)
	}
	return st, func() { _ = st.Close() }, nil
}

// revokeRecoveredUserSessions 在 redis 共享后端下撤销用户全部会话；memory
// 后端无共享会话（仍须重启 olreg）。Redis 不可用时返回错误：重置已完成但
// 会话未撤销，须修复 Redis 后重试。
func revokeRecoveredUserSessions(ctx context.Context, cfg *registry.Config, userID uint64) (bool, error) {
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
		Short: "Reset a user's password (sets must_change_password, revokes nothing online)",
		Long: recoveryPreamble + `
Examples:
  olreg admin reset-password -c /etc/overlink/olreg.yaml --user admin
  olreg admin reset-password -c ... --user admin --password 'new-secret-123'

If --password is omitted, the password is read from stdin. The new password is
validated (8–72 bytes), stored as bcrypt(cost 10), and must_change_password is set.
`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRecoveryConfig(*configPath)
			if err != nil {
				return err
			}
			if strings.TrimSpace(user) == "" {
				return errors.New("--user is required")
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
			ctx := cmd.Context()
			ctx, stop := signalContext(ctx)
			defer stop()
			st, closeStore, err := openRecoveryStore(ctx, cfg)
			if err != nil {
				return err
			}
			defer closeStore()
			u, err := st.GetUserByUsernameOrEmail(ctx, user)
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
			_ = st.DeleteUserTokens(ctx, u.ID, store.UserTokenResetPassword)
			// T2：管理员重置等同密码重置，撤销该用户全部 API Token。
			_, _ = st.DeleteAPITokensForUser(ctx, u.ID)
			writeRecoveryAudit(ctx, st, store.AuditEvent{
				Actor:  "cli",
				Method: "cli",
				Action: "admin.reset_password",
				Target: u.Username,
				Detail: map[string]any{"user_id": u.ID, "must_change_password": true},
				Roles:  []string{"system"},
				TeamID: 0,
			})
			fmt.Printf("password reset for %s (id=%d); must_change_password=true\n", u.Username, u.ID)
			shared, err := revokeRecoveredUserSessions(ctx, cfg, u.ID)
			if err != nil {
				return err
			}
			if shared {
				fmt.Println("revoked all shared (redis) sessions")
			} else {
				fmt.Println("restart olreg to invalidate existing sessions")
			}
			return registry.ValidateStartupState(ctx, st, cfg)
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "username or email")
	cmd.Flags().StringVar(&password, "password", "", "new password (omit to read from stdin)")
	return cmd
}

func newResetTOTPCmd(configPath *string) *cobra.Command {
	var user string
	cmd := &cobra.Command{
		Use:   "reset-totp",
		Short: "Clear a user's TOTP secret and disable TOTP (recovery-code reset)",
		Long: recoveryPreamble + `
Example:
  olreg admin reset-totp -c /etc/overlink/olreg.yaml --user admin
`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRecoveryConfig(*configPath)
			if err != nil {
				return err
			}
			if strings.TrimSpace(user) == "" {
				return errors.New("--user is required")
			}
			ctx, stop := signalContext(cmd.Context())
			defer stop()
			st, closeStore, err := openRecoveryStore(ctx, cfg)
			if err != nil {
				return err
			}
			defer closeStore()
			u, err := st.GetUserByUsernameOrEmail(ctx, user)
			if err != nil {
				return fmt.Errorf("user %q: %w", user, err)
			}
			if err := st.SetUserTOTP(ctx, u.ID, false, ""); err != nil {
				return err
			}
			// T2：恢复码随 secret 一并清除；撤销 API Token（会话靠重启失效）。
			_ = st.DeleteUserRecoveryCodes(ctx, u.ID)
			_, _ = st.DeleteAPITokensForUser(ctx, u.ID)
			writeRecoveryAudit(ctx, st, store.AuditEvent{
				Actor:  "cli",
				Method: "cli",
				Action: "admin.reset_totp",
				Target: u.Username,
				Detail: map[string]any{"user_id": u.ID},
				Roles:  []string{"system"},
			})
			fmt.Printf("TOTP cleared for %s (id=%d)\n", u.Username, u.ID)
			shared, err := revokeRecoveredUserSessions(ctx, cfg, u.ID)
			if err != nil {
				return err
			}
			if shared {
				fmt.Println("revoked all shared (redis) sessions")
			} else {
				fmt.Println("restart olreg to invalidate existing sessions")
			}
			return registry.ValidateStartupState(ctx, st, cfg)
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "username or email")
	return cmd
}

func newEnsureOwnerCmd(configPath *string) *cobra.Command {
	var teamID, userID uint64
	cmd := &cobra.Command{
		Use:   "ensure-owner",
		Short: "Ensure a user is the single enabled owner of a team (break-glass)",
		Long: recoveryPreamble + `
The command (transactionally) enables the user if disabled, adds them as a team
member when missing, demotes the current owner to admin, then promotes the target
(the unique owner index guarantees at most one owner at any time).

Example:
  olreg admin ensure-owner -c /etc/overlink/olreg.yaml --team 1 --user 1
`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRecoveryConfig(*configPath)
			if err != nil {
				return err
			}
			if teamID == 0 || userID == 0 {
				return errors.New("--team and --user are required")
			}
			ctx, stop := signalContext(cmd.Context())
			defer stop()
			st, closeStore, err := openRecoveryStore(ctx, cfg)
			if err != nil {
				return err
			}
			defer closeStore()
			team, err := st.GetTeam(ctx, teamID)
			if err != nil {
				return fmt.Errorf("team %d: %w", teamID, err)
			}
			u, err := st.GetUserByID(ctx, userID)
			if err != nil {
				return fmt.Errorf("user %d: %w", userID, err)
			}
			if u.Disabled {
				if err := st.SetUserDisabled(ctx, u.ID, false); err != nil {
					return err
				}
				fmt.Printf("user %s (id=%d) re-enabled\n", u.Username, u.ID)
			}
			if _, err := st.GetTeamMember(ctx, teamID, userID); err != nil {
				if !errors.Is(err, store.ErrNotFound) {
					return err
				}
				if err := st.AddTeamMember(ctx, teamID, userID, store.RoleAdmin); err != nil {
					return fmt.Errorf("add user to team: %w", err)
				}
				fmt.Printf("user %s added to team %d as admin\n", u.Username, teamID)
			}
			if team.Kind == store.TeamPersonal {
				fmt.Fprintln(os.Stderr, "warning: transferring ownership of a personal team is a break-glass action")
			}
			if err := st.TransferTeamOwner(ctx, teamID, userID); err != nil {
				return fmt.Errorf("transfer owner: %w", err)
			}
			writeRecoveryAudit(ctx, st, store.AuditEvent{
				TeamID:      teamID,
				ActorUserID: userID,
				Actor:       "cli",
				Method:      "cli",
				Action:      "admin.ensure_owner",
				Target:      fmt.Sprintf("team:%d", teamID),
				Detail:      map[string]any{"team_id": teamID, "owner_user_id": userID, "username": u.Username},
				Roles:       []string{"system"},
			})
			fmt.Printf("team %d (%s) owner = %s (id=%d)\n", teamID, team.Name, u.Username, userID)
			if err := registry.ValidateStartupState(ctx, st, cfg); err != nil {
				return fmt.Errorf("startup invariants still violated (other teams may need repair): %w", err)
			}
			return nil
		},
	}
	cmd.Flags().Uint64Var(&teamID, "team", 0, "team id")
	cmd.Flags().Uint64Var(&userID, "user", 0, "user id")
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

// writeRecoveryAudit 尽力写入审计（失败只告警，不阻断恢复操作）。
func writeRecoveryAudit(ctx context.Context, st store.Store, ev store.AuditEvent) {
	log, err := logging.New("warn")
	if err != nil || log == nil {
		log = slog.Default()
	}
	if err := st.AppendAudit(ctx, ev); err != nil {
		log.Warn("write recovery audit", "err", err)
	}
}

// signalContext 让恢复命令可被 Ctrl-C/SIGTERM 中断。
func signalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}
