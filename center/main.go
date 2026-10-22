package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/lanmusec/teleporter/center/internal/app"
	"github.com/lanmusec/teleporter/shared/logging"
	"github.com/lanmusec/teleporter/shared/version"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "tcenter:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var configPath string
	var connectTo []string

	cmd := &cobra.Command{
		Use:           "tcenter",
		Short:         "teleporter registry (control plane)",
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := app.LoadFile(configPath)
			if err != nil {
				return err
			}
			if err := cfg.Validate(); err != nil {
				return err
			}
			log, err := logging.New(cfg.Log.Level)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return app.Run(ctx, cfg, log, connectTo)
		},
	}

	cmd.Flags().StringSliceVar(&connectTo, "connect", nil, "debug: dial and ping these multiaddrs (with /p2p/<peer-id>) after start")
	cmd.PersistentFlags().StringVarP(&configPath, "config", "c", "", "path to YAML config file")
	_ = cmd.MarkPersistentFlagRequired("config")
	cmd.AddCommand(newAdminCmd(&configPath))
	cmd.AddCommand(newPlatformCmd(&configPath))
	cmd.AddCommand(newAuditCmd(&configPath))

	return cmd
}
