package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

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
	var connectDelay time.Duration
	var pingInterval time.Duration

	cmd := &cobra.Command{
		Use:           "tgateway",
		Short:         "teleporter gateway (L3 tunnel endpoint)",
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
			log, err := logging.New(cfg.Log.Level)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return gateway.Run(ctx, cfg, log, connectTo, connectDelay, pingInterval)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to YAML config file")
	cmd.Flags().StringSliceVar(&connectTo, "connect", nil, "debug: dial and ping these multiaddrs (with /p2p/<peer-id>) after start")
	cmd.Flags().DurationVar(&connectDelay, "connect-delay", 0, "debug: wait before dialing -connect targets (DCUtR needs both sides settled)")
	cmd.Flags().DurationVar(&pingInterval, "ping-interval", 0, "debug: keep pinging -connect targets at this interval (0 = ping once)")
	_ = cmd.MarkFlagRequired("config")

	return cmd
}
