package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/lanmusec/teleporter/relay/internal/relay"
	"github.com/lanmusec/teleporter/shared/logging"
	"github.com/lanmusec/teleporter/shared/version"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "trelay:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var configPath string
	var connectTo []string

	cmd := &cobra.Command{
		Use:           "trelay",
		Short:         "teleporter relay (circuit relay v2 fallback)",
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := relay.LoadFile(configPath)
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
			return relay.Run(ctx, cfg, log, connectTo)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to YAML config file")
	cmd.Flags().StringSliceVar(&connectTo, "connect", nil, "debug: dial and ping these multiaddrs (with /p2p/<peer-id>) after start")
	_ = cmd.MarkFlagRequired("config")

	return cmd
}
