package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/lanmusec/teleporter/gateway/internal/gateway"
	"github.com/lanmusec/teleporter/shared/logging"
	"github.com/lanmusec/teleporter/shared/version"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "tgateway:", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var configPath string
	var connectTo []string
	var checkOnly bool

	cmd := &cobra.Command{
		Use:           "tgateway",
		Short:         "teleporter L3 overlay gateway",
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := gateway.LoadFile(configPath)
			if err != nil {
				return err
			}
			if err := cfg.Validate(); err != nil {
				return err
			}
			if checkOnly {
				fmt.Println("tgateway config ok")
				return nil
			}
			log, err := logging.New(cfg.Log.Level)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return gateway.Run(ctx, cfg, log, connectTo)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to YAML config file")
	cmd.Flags().StringSliceVar(&connectTo, "connect", nil, "debug: dial and ping these multiaddrs after start")
	cmd.Flags().BoolVar(&checkOnly, "check", false, "validate the config and exit")
	_ = cmd.MarkFlagRequired("config")

	cleanup := &cobra.Command{
		Use:           "cleanup",
		Short:         "remove TUN/nft resources left by an unclean shutdown",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := gateway.LoadFile(configPath)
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
			return gateway.Cleanup(cmd.Context(), cfg, log)
		},
	}
	cleanup.Flags().StringVarP(&configPath, "config", "c", "", "path to YAML config file")
	_ = cleanup.MarkFlagRequired("config")
	cmd.AddCommand(cleanup)
	return cmd
}
