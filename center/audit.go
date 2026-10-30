package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// Offline audit chain verification: connects directly to PostgreSQL (like the
// recovery commands), recomputes the global hash chain, and locates the first
// break; finding a break returns a non-zero exit code.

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
	return &cobra.Command{
		Use:     "verify",
		Short:   "Verify the global audit chain",
		Example: `  tcenter audit verify -c /etc/teleporter/tcenter.yaml`,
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

			breaks, err := st.VerifyAudit(ctx)
			if err != nil {
				return fmt.Errorf("verify audit: %w", err)
			}
			if len(breaks) == 0 {
				fmt.Println("OK: global audit chain verified")
				return nil
			}
			for _, b := range breaks {
				fmt.Printf("BREAK row=%d seq=%d kind=%s detail=%s\n", b.RowID, b.Seq, b.Kind, b.Detail)
			}
			return fmt.Errorf("audit chain verification failed: %d break(s)", len(breaks))
		},
	}
}
