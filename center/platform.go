package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// 平台管理员 CLI：离线直连 PostgreSQL（与 admin 恢复命令一致），不依赖在线
// tcenter 会话。首个平台管理员（或锁死后的破窗恢复）用此入口。

func newPlatformCmd(configPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "platform",
		Short: "Offline platform-admin management (grant/revoke/list)",
		Long: `Offline platform administrator commands (run on the tcenter host with the same config/DSN).

Platform permission is separate from team roles. The first platform admin must be
granted here; afterwards the platform API can grant/revoke (with TOTP step-up).
`,
	}
	cmd.AddCommand(
		newPlatformGrantCmd(configPath),
		newPlatformRevokeCmd(configPath),
		newPlatformListCmd(configPath),
	)
	return cmd
}

func newPlatformGrantCmd(configPath *string) *cobra.Command {
	var user string
	cmd := &cobra.Command{
		Use:     "grant",
		Short:   "Grant platform admin to a user",
		Example: `  tcenter platform grant -c /etc/teleporter/tcenter.yaml --user admin`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRecoveryConfig(*configPath)
			if err != nil {
				return err
			}
			user = strings.TrimSpace(user)
			if user == "" {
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
			if err := st.AddPlatformAdmin(ctx, u.ID, 0); err != nil {
				if errors.Is(err, store.ErrExists) {
					fmt.Printf("%s (id=%d) is already a platform admin\n", u.Username, u.ID)
					return nil
				}
				return fmt.Errorf("grant platform admin %q: %w", u.Username, err)
			}
			writeRecoveryAudit(ctx, st, store.AuditEvent{
				Actor:  "cli",
				Method: "cli",
				Scope:  "platform",
				Action: "platform.admin.grant",
				Target: fmt.Sprintf("user:%d", u.ID),
				Detail: map[string]any{"user_id": u.ID, "username": u.Username},
				Roles:  []string{"system"},
			})
			fmt.Printf("platform admin granted: %s (id=%d)\n", u.Username, u.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "username or email")
	return cmd
}

func newPlatformRevokeCmd(configPath *string) *cobra.Command {
	var user string
	cmd := &cobra.Command{
		Use:     "revoke",
		Short:   "Revoke platform admin from a user (last admin is protected)",
		Example: `  tcenter platform revoke -c /etc/teleporter/tcenter.yaml --user ops`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadRecoveryConfig(*configPath)
			if err != nil {
				return err
			}
			user = strings.TrimSpace(user)
			if user == "" {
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
			if err := st.RemovePlatformAdmin(ctx, u.ID); err != nil {
				if errors.Is(err, store.ErrLastPlatformAdmin) {
					return fmt.Errorf("refusing to revoke %q: it is the last platform admin", u.Username)
				}
				return fmt.Errorf("revoke platform admin %q: %w", u.Username, err)
			}
			writeRecoveryAudit(ctx, st, store.AuditEvent{
				Actor:  "cli",
				Method: "cli",
				Scope:  "platform",
				Action: "platform.admin.revoke",
				Target: fmt.Sprintf("user:%d", u.ID),
				Detail: map[string]any{"user_id": u.ID, "username": u.Username},
				Roles:  []string{"system"},
			})
			fmt.Printf("platform admin revoked: %s (id=%d)\n", u.Username, u.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&user, "user", "", "username or email")
	return cmd
}

func newPlatformListCmd(configPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "list",
		Short:   "List platform admins",
		Example: `  tcenter platform list -c /etc/teleporter/tcenter.yaml`,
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
			admins, err := st.ListPlatformAdmins(ctx)
			if err != nil {
				return err
			}
			if len(admins) == 0 {
				fmt.Println("no platform admins")
				return nil
			}
			for _, a := range admins {
				name := "?"
				if u, err := st.GetUserByID(ctx, a.UserID); err == nil {
					name = u.Username
				}
				granted := "cli/system"
				if a.GrantedBy != 0 {
					granted = fmt.Sprintf("user:%d", a.GrantedBy)
				}
				fmt.Printf("%d\t%s\tgranted_by=%s\tcreated_at=%s\n",
					a.UserID, name, granted, a.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
			}
			return nil
		},
	}
	return cmd
}
