// tporter-net-helper is the privileged TUN capture component. On macOS and
// Linux it runs as a root system daemon; on Windows it runs as a LocalSystem
// service. It owns the TUN device, split routes, and OS DNS settings, and
// exposes only the narrow control API defined by internal/control.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/control"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/platform"
	"github.com/lanmusec/teleporter/shared/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		handled, err := runPlatformService(func(ctx context.Context) error {
			return runCommand(ctx, os.Args[2:])
		})
		if handled {
			if err != nil {
				fmt.Fprintln(os.Stderr, "tporter-net-helper service:", err)
				os.Exit(1)
			}
			return
		}
		if err := runCommand(context.Background(), os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "tporter-net-helper run:", err)
			os.Exit(1)
		}
	case "install":
		if err := installCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "tporter-net-helper install:", err)
			os.Exit(1)
		}
	case "uninstall":
		if err := uninstallCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "tporter-net-helper uninstall:", err)
			os.Exit(1)
		}
	case "version", "--version", "-version":
		fmt.Println(version.Version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  tporter-net-helper run [--state-dir DIR] [--socket PATH] [--token-file FILE] [--token-dir DIR] [--log-level LEVEL]
  tporter-net-helper install --token-file FILE [--peer ID] [--wintun DLL]
  tporter-net-helper uninstall
  tporter-net-helper version`)
}

func runCommand(parent context.Context, args []string) error {
	fs := newFlagSet("run")
	stateDir := fs.String("state-dir", "", "helper state directory")
	endpoint := fs.String("socket", "", "IPC endpoint override")
	tokenFile := fs.String("token-file", "", "file containing a shared caller token")
	tokenDir := fs.String("token-dir", "", "directory containing per-peer token hashes")
	logLevel := fs.String("log-level", "info", "debug|info|warn|error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths, err := platform.DefaultPaths()
	if err != nil {
		return err
	}
	if *stateDir == "" {
		*stateDir = paths.StateDir
	}
	if *endpoint == "" {
		*endpoint = paths.Endpoint
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	_ = os.Chmod(*stateDir, 0o700)

	logWriter, err := platform.OpenLogWriter(*stateDir)
	if err != nil {
		return fmt.Errorf("open helper log: %w", err)
	}
	if logWriter != nil {
		defer logWriter.Close()
	} else {
		logWriter = os.Stderr
	}
	logger, err := newLogger(logWriter, *logLevel)
	if err != nil {
		return err
	}

	// The lock must be held before Recover: a duplicate helper must not restore
	// routes and DNS and then fail to bind its endpoint.
	lock, err := platform.AcquireInstanceLock(*stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	tokenHash, err := loadTokenHash(*tokenFile)
	if err != nil {
		return err
	}
	authTokenDir := paths.TokenDir
	if *tokenDir != "" {
		authTokenDir = *tokenDir
	}
	if authTokenDir == "" && tokenHash == nil {
		logger.Warn("net-helper token is not configured; relying on endpoint permissions")
	}

	backend, err := platform.NewBackend(logger)
	if err != nil {
		return err
	}
	srv, err := control.NewServer(control.Config{
		StateDir: *stateDir,
		Version:  version.Version,
		Platform: platform.Name(),
		Auth: control.AuthConfig{
			TokenHash: tokenHash,
			TokenDir:  authTokenDir,
			PeerID:    platform.PeerID,
		},
		Logger: logger,
	}, backend)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()

	recoverCtx, cancelRecover := context.WithTimeout(ctx, 60*time.Second)
	err = srv.Recover(recoverCtx)
	cancelRecover()
	if err != nil {
		// Keep serving: the conflict journal makes apply fail with
		// restore_required until it is resolved explicitly.
		logger.Error("startup TUN recovery failed", "err", err)
	}

	ln, actual, err := platform.Listen(*endpoint)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := writeEndpointInfo(*stateDir, actual); err != nil {
		logger.Warn("write endpoint info failed", "err", err)
	}
	defer removeEndpointInfo(*stateDir)
	logger.Info("tporter net-helper started", "endpoint", actual, "version", version.Version)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, ln) }()
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errCh:
	}
	_ = ln.Close()
	srv.Shutdown()
	if serveErr != nil {
		return serveErr
	}
	logger.Info("tporter net-helper stopped")
	return nil
}

func installCommand(args []string) error {
	fs := newFlagSet("install")
	tokenFile := fs.String("token-file", "", "file containing the caller token")
	peer := fs.String("peer", "", "caller identity (Windows SID)")
	wintun := fs.String("wintun", "", "path to the official wintun.dll (Windows)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tokenFile == "" {
		return fmt.Errorf("--token-file is required")
	}
	return platform.Install(platform.InstallOptions{
		TokenFile: *tokenFile,
		Peer:      *peer,
		WintunDLL: *wintun,
	})
}

func uninstallCommand(args []string) error {
	fs := newFlagSet("uninstall")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return platform.Uninstall()
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("tporter-net-helper "+name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func newLogger(w io.Writer, levelText string) (*slog.Logger, error) {
	var level slog.Level
	switch levelText {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q", levelText)
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})), nil
}

func loadTokenHash(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	token, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read token file: %w", err)
	}
	sum := sha256.Sum256(token)
	return sum[:], nil
}

// TokenHashHex converts a caller token to the on-disk authorization format.
func TokenHashHex(token []byte) string {
	sum := sha256.Sum256(token)
	return hex.EncodeToString(sum[:])
}

func writeEndpointInfo(stateDir, endpoint string) error {
	info := fmt.Sprintf(`{"endpoint":%q,"pid":%d,"version":%q,"protocol_version":%q}`+"\n",
		endpoint, os.Getpid(), version.Version, controlProtocolVersion)
	path := filepath.Join(stateDir, "endpoint.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(info), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func removeEndpointInfo(stateDir string) {
	_ = os.Remove(filepath.Join(stateDir, "endpoint.json"))
}

// controlProtocolVersion mirrors model.ProtocolVersion for endpoint metadata.
const controlProtocolVersion = "1"
