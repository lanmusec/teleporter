package main

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// 审计链离线校验：直接连接 PostgreSQL（与恢复命令一致），重算 hash 链并
// 定位首个（--all 时全部）断点；发现断点返回非零退出码。

func newAuditCmd(configPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Offline audit hash-chain verification",
		Long: `Offline audit verification (run on the tcenter host with the same config/DSN).

Recomputes sha256(prev_hash || canonical(event)) for chained rows. Legacy rows
(hash_version=0) are skipped. Detects missing chain_seq, prev_hash/hash mismatch,
and head/tail inconsistency. Exits non-zero when a break is found.
`,
	}
	cmd.AddCommand(newAuditVerifyCmd(configPath))
	return cmd
}

func newAuditVerifyCmd(configPath *string) *cobra.Command {
	var (
		scope string
		id    uint64
		all   bool
	)
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify one audit chain or all chains",
		Example: `  tcenter audit verify -c /etc/teleporter/tcenter.yaml --scope team --id 1
  tcenter audit verify -c /etc/teleporter/tcenter.yaml --scope platform
  tcenter audit verify -c /etc/teleporter/tcenter.yaml --all`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if all && (scope != "" || id != 0) {
				return errors.New("--all cannot be combined with --scope/--id")
			}
			if !all {
				switch scope {
				case "team":
					if id == 0 {
						return errors.New("--id is required for --scope team")
					}
				case "platform", "account":
					if id != 0 {
						return errors.New("--id is only valid for --scope team (platform/account use 0)")
					}
				case "":
					return errors.New("--scope (team|platform|account) or --all is required")
				default:
					return fmt.Errorf("invalid --scope %q (team|platform|account)", scope)
				}
			}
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

			var breaks []store.AuditBreak
			if all {
				breaks, err = st.VerifyAll(ctx)
			} else {
				breaks, err = st.VerifyAudit(ctx, scope, id)
			}
			if err != nil {
				return fmt.Errorf("verify audit: %w", err)
			}
			if len(breaks) == 0 {
				if all {
					fmt.Println("OK: all audit chains verified")
				} else if scope == "team" {
					fmt.Printf("OK: scope=team id=%d\n", id)
				} else {
					fmt.Printf("OK: scope=%s id=0\n", scope)
				}
				return nil
			}
			for _, b := range breaks {
				fmt.Printf("BREAK scope=%s id=%d row=%d seq=%d kind=%s detail=%s\n",
					b.Scope, b.ScopeID, b.RowID, b.Seq, b.Kind, b.Detail)
			}
			return fmt.Errorf("audit chain verification failed: %d break(s)", len(breaks))
		},
	}
	cmd.Flags().StringVar(&scope, "scope", "", "chain scope: team|platform|account")
	cmd.Flags().Uint64Var(&id, "id", 0, "team id (required for --scope team)")
	cmd.Flags().BoolVar(&all, "all", false, "verify all chains")
	return cmd
}
