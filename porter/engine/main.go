// tporter-engine is the PC client Go sidecar: device identity, center
// enrollment/refresh, overlay session, relay-only data plane and (optionally,
// for headless Linux) a local TUN capture. Electron controls it over a
// UDS/named pipe; packet data never crosses that control channel.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/lanmusec/teleporter/porter/engine/control"
	"github.com/lanmusec/teleporter/porter/engine/engine"
	"github.com/lanmusec/teleporter/shared/version"
)

func main() {
	var (
		controlEndpoint string
		controlStdio    bool
		enableCapture   bool
		tunName         string
		mtu             int
		helperSocket    string
		helperTokenFile string
		logLevel        string
		relayOnly       bool
		showVersion     bool
	)
	flag.StringVar(&controlEndpoint, "control", "", "control endpoint (UDS path or \\\\.\\pipe\\name)")
	flag.BoolVar(&controlStdio, "control-stdio", false, "serve JSON-RPC over stdio (dev/test only)")
	flag.BoolVar(&enableCapture, "capture", false, "create a local Linux TUN (headless/testing; requires root)")
	flag.StringVar(&helperSocket, "helper-socket", "", "privileged net-helper control socket")
	flag.StringVar(&helperTokenFile, "helper-token-file", "", "file containing the net-helper control token")
	flag.StringVar(&tunName, "tun", "tporter0", "capture TUN interface name")
	flag.IntVar(&mtu, "mtu", 1350, "capture MTU")
	flag.BoolVar(&relayOnly, "relay-only", false, "disable DCUtR direct data paths and use only the relay")
	flag.StringVar(&logLevel, "log-level", "info", "log level: debug|info|warn|error")
	flag.BoolVar(&showVersion, "version", false, "print version")
	flag.Parse()

	if showVersion {
		fmt.Println(version.Version)
		return
	}
	if (controlEndpoint == "") == !controlStdio {
		fmt.Fprintln(os.Stderr, "tporter-engine: exactly one of --control or --control-stdio is required")
		os.Exit(2)
	}

	level := slog.LevelInfo
	switch logLevel {
	case "debug":
		level = slog.LevelDebug
	case "info":
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		fmt.Fprintf(os.Stderr, "tporter-engine: invalid --log-level %q\n", logLevel)
		os.Exit(2)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	logger.Info("teleporter engine starting", "version", version.Version)

	if helperSocket != "" && enableCapture {
		logger.Error("--capture and --helper-socket are mutually exclusive")
		os.Exit(2)
	}
	helperToken := ""
	if helperSocket != "" {
		if helperTokenFile == "" {
			logger.Error("--helper-socket requires --helper-token-file")
			os.Exit(2)
		}
		raw, err := os.ReadFile(helperTokenFile)
		if err != nil {
			logger.Error("read helper token file", "err", err)
			os.Exit(1)
		}
		helperToken = strings.TrimSpace(string(raw))
		if helperToken == "" {
			logger.Error("helper token file is empty")
			os.Exit(1)
		}
	}
	eng, err := engine.New(engine.Settings{
		EnableCapture: enableCapture,
		TunName:       tunName,
		MTU:           mtu,
		HelperSocket:  helperSocket,
		HelperToken:   helperToken,
		RelayOnly:     relayOnly,
	}, logger)
	if err != nil {
		logger.Error("engine init failed", "err", err)
		os.Exit(1)
	}
	srv, err := control.New(eng, logger, version.Version)
	if err != nil {
		logger.Error("control init failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if controlStdio {
		err = srv.ServeConn(ctx, control.StdioConn())
	} else {
		listener, lerr := control.Listen(controlEndpoint)
		if lerr != nil {
			logger.Error("control listen failed", "err", lerr)
			eng.Shutdown()
			os.Exit(1)
		}
		go func() {
			<-ctx.Done()
			_ = listener.Close()
		}()
		err = srv.Serve(ctx, listener)
		_ = listener.Close()
	}
	eng.Shutdown()
	if err != nil && ctx.Err() == nil {
		logger.Error("engine exited", "err", err)
		os.Exit(1)
	}
	logger.Info("teleporter engine stopped")
}
