// tporter-net-helper is the privileged TUN capture component. It owns one
// overlay capture at a time, installs only the center-authorized virtual
// prefixes, and exposes an authenticated local control API plus a separate
// packet conduit. It never proxies, resolves DNS, or touches system routes
// beyond the prefixes supplied by the engine.
package main

import (
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/helper"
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
			fmt.Fprintln(os.Stderr, "tporter-net-helper run:", err)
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
  tporter-net-helper run [--state-dir DIR] [--socket PATH] [--conduit PATH]
                         --token-file FILE [--allow-uid UID] [--log-level LEVEL]
  tporter-net-helper version`)
}

func runCommand(args []string) error {
	fs := flag.NewFlagSet("tporter-net-helper run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	stateDir := fs.String("state-dir", "/var/lib/teleporter/nethelper", "helper state/journal directory")
	endpoint := fs.String("socket", "/run/teleporter-nethelper/control.sock", "control socket path")
	conduit := fs.String("conduit", "", "packet conduit socket path (default: state-dir/conduit.sock)")
	tokenFile := fs.String("token-file", "", "file containing the local caller token")
	allowUID := fs.Int("allow-uid", -1, "only accept this local UID (default: token file owner)")
	logLevel := fs.String("log-level", "info", "debug|info|warn|error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tokenFile == "" {
		return fmt.Errorf("--token-file is required")
	}
	if *stateDir == "" {
		return fmt.Errorf("--state-dir is required")
	}
	if *conduit == "" {
		*conduit = filepath.Join(filepath.Dir(*endpoint), "conduit.sock")
	}
	for _, path := range []string{*endpoint, *conduit} {
		if within(*stateDir, filepath.Dir(path)) {
			return fmt.Errorf("control/conduit sockets must not live inside the root-only state directory %s", *stateDir)
		}
	}
	level, err := parseLevel(*logLevel)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(token))
	ownerUID, ownerOK := helper.FileOwnerUID(*tokenFile)
	var allowed *uint32
	switch {
	case *allowUID >= 0:
		uid := uint32(*allowUID)
		allowed = &uid
	case ownerOK:
		allowed = &ownerUID
	default:
		logger.Warn("cannot determine token file owner; set --allow-uid to restrict callers")
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	_ = os.Chmod(*stateDir, 0o700)
	if err := helper.RequirePrivileges(); err != nil {
		return err
	}

	// Bind the control endpoint first: it acts as the single-instance lock and
	// prevents a second helper from recovering/removing a live capture.
	ln, err := helper.ListenControl(*endpoint, allowed)
	if err != nil {
		return fmt.Errorf("listen control endpoint: %w", err)
	}
	defer ln.Close()

	srv, err := helper.New(helper.Config{
		StateDir: *stateDir, ConduitPath: *conduit, TokenHash: sum[:],
		AllowedUID: allowed, Version: version.Version, Platform: runtime.GOOS, Logger: logger,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Recover(ctx); err != nil {
		return fmt.Errorf("recover stale capture: %w", err)
	}
	logger.Info("tporter net-helper started", "endpoint", *endpoint, "conduit", *conduit, "version", version.Version)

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

func parseLevel(text string) (slog.Level, error) {
	switch text {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid --log-level %q", text)
	}
}

func readToken(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat token file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file %s must not be accessible by group/others (mode %o)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 16 {
		return "", fmt.Errorf("token file must contain at least 16 bytes")
	}
	return token, nil
}

func within(parent, child string) bool {
	absParent, err := filepath.Abs(parent)
	if err != nil {
		return false
	}
	absChild, err := filepath.Abs(child)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absParent, absChild)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
