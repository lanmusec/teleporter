// tporter-helper 是系统代理组件的常驻进程。macOS 上以 root LaunchDaemon
// 运行并通过 networksetup 修改代理；Windows/Linux 以当前用户级进程运行。
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lanmusec/teleporter/shared/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		if err := runCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "tporter-helper run:", err)
			os.Exit(1)
		}
	case "install":
		if err := installCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "tporter-helper install:", err)
			os.Exit(1)
		}
	case "uninstall":
		if err := uninstallCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "tporter-helper uninstall:", err)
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
  tporter-helper run [--state-dir DIR] [--socket PATH] [--token-file FILE] [--log-level LEVEL]
  tporter-helper install --token-file FILE
  tporter-helper uninstall
  tporter-helper version`)
}

func runCommand(args []string) error {
	fs := newFlagSet("run")
	stateDir := fs.String("state-dir", "", "helper state directory")
	socket := fs.String("socket", "", "IPC endpoint override")
	tokenFile := fs.String("token-file", "", "file containing the caller token")
	logLevel := fs.String("log-level", "info", "debug|info|warn|error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	logger, err := newLogger(*logLevel)
	if err != nil {
		return err
	}
	defState, defSocket, err := defaultPaths()
	if err != nil {
		return err
	}
	if *stateDir == "" {
		*stateDir = defState
	}
	if *socket == "" {
		*socket = defSocket
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	_ = os.Chmod(*stateDir, 0o700)

	// 必须在 Recover 之前持锁：重复实例不得先恢复系统代理再因绑定失败退出。
	lock, err := acquireInstanceLock(*stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	tokenDir := defaultTokenDir(*stateDir)
	tokenHash, err := loadTokenHash(*tokenFile)
	if err != nil {
		return err
	}
	if tokenDir == "" && tokenHash == nil {
		logger.Warn("helper token is not configured; relying on endpoint permissions")
	}
	backend, err := newBackend(logger)
	if err != nil {
		return err
	}
	srv, err := NewServer(serverConfig{
		stateDir:  *stateDir,
		version:   version.Version,
		platform:  platformName(),
		tokenHash: tokenHash,
		tokenDir:  tokenDir,
	}, backend, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	recoverCtx, cancelRecover := context.WithTimeout(ctx, 60*time.Second)
	err = srv.Recover(recoverCtx)
	cancelRecover()
	if err != nil {
		logger.Error("startup system proxy recovery failed", "err", err)
	}
	startSessionMonitor(ctx, logger, srv)

	ln, actualEndpoint, err := listenPlatform(*socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err := writeEndpointInfo(*stateDir, actualEndpoint); err != nil {
		logger.Warn("write endpoint info failed", "err", err)
	}
	defer removeEndpointInfo(*stateDir)
	logger.Info("tporter helper started", "endpoint", actualEndpoint, "version", version.Version)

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
	logger.Info("tporter helper stopped")
	return nil
}

func installCommand(args []string) error {
	fs := newFlagSet("install")
	tokenFile := fs.String("token-file", "", "file containing the caller token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tokenFile == "" {
		return fmt.Errorf("--token-file is required")
	}
	return installPlatform(*tokenFile)
}

func uninstallCommand(args []string) error {
	fs := newFlagSet("uninstall")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return uninstallPlatform()
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("tporter-helper "+name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func newLogger(levelText string) (*slog.Logger, error) {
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
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})), nil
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

func tokenHashHex(sum []byte) string { return hex.EncodeToString(sum) }

func writeEndpointInfo(stateDir, endpoint string) error {
	info := fmt.Sprintf(`{"endpoint":%q,"pid":%d,"version":%q,"protocol_version":%q}`+"\n",
		endpoint, os.Getpid(), version.Version, helperProtocolVersion)
	path := filepath.Join(stateDir, "endpoint.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(info), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func removeEndpointInfo(stateDir string) {
	_ = os.Remove(filepath.Join(stateDir, "endpoint.json"))
}

// listenPlatform / defaultPaths / defaultTokenDir / platformName /
// installPlatform / uninstallPlatform / newBackend / peerUID 由各平台文件实现。
