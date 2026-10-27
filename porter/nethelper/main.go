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
	"io"
	"log"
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
	command := os.Args[1]
	var err error
	switch command {
	case "run":
		err = runCommand(os.Args[2:])
	case "service":
		err = runServiceCommand(os.Args[2:])
	case "install-service":
		err = runInstallServiceCommand(os.Args[2:])
	case "uninstall-service":
		err = runUninstallServiceCommand(os.Args[2:])
	case "version", "--version", "-version":
		fmt.Println(version.Version)
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "tporter-net-helper %s: %v\n", command, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  tporter-net-helper run [--state-dir DIR] [--socket PATH] [--conduit PATH]
                         --token-file FILE [--allow-uid UID] [--allow-sid SID]
                         [--log-file FILE] [--log-level LEVEL]
  tporter-net-helper service [--root DIR] [--service-name NAME] [--log-level LEVEL]   (Windows)
  tporter-net-helper install-service [--root DIR] [--service-name NAME] [--source-dir DIR]
                         [--allow-sid SID] [--remove-sid SID] [--control-pipe PIPE]
                         [--conduit-base PIPE] [--force]                            (Windows)
  tporter-net-helper uninstall-service [--root DIR] [--service-name NAME] [--force]  (Windows)
  tporter-net-helper version`)
}

type runOptions struct {
	stateDir    string
	endpoint    string
	conduit     string
	tokenFile   string
	allowedUID  *uint32
	allowedSIDs []string
	logger      *slog.Logger
}

func runCommand(args []string) error {
	fs := flag.NewFlagSet("tporter-net-helper run", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	stateDir := fs.String("state-dir", defaultStateDir(), "helper state/journal directory")
	endpoint := fs.String("socket", defaultControlEndpoint(), "control socket or named pipe")
	conduit := fs.String("conduit", defaultConduitBase(), "packet conduit socket or named pipe base")
	tokenFile := fs.String("token-file", "", "file containing the local caller token")
	allowUID := fs.Int("allow-uid", -1, "only accept this local UID (default: token file owner)")
	var allowedSIDs []string
	fs.Func("allow-sid", "Windows: allow this user SID to use the control pipe (repeatable)", func(value string) error {
		allowedSIDs = append(allowedSIDs, value)
		return nil
	})
	logLevel := fs.String("log-level", "info", "debug|info|warn|error")
	logFile := fs.String("log-file", "", "append logs to this file")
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
		if runtime.GOOS == "windows" {
			*conduit = defaultConduitBase()
		} else {
			*conduit = filepath.Join(filepath.Dir(*endpoint), "conduit.sock")
		}
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{*endpoint, *conduit} {
			if within(*stateDir, filepath.Dir(path)) {
				return fmt.Errorf("control/conduit sockets must not live inside the root-only state directory %s", *stateDir)
			}
		}
	}
	level, err := parseLevel(*logLevel)
	if err != nil {
		return err
	}
	logger, err := newLogger(level, *logFile, true)
	if err != nil {
		return err
	}
	var allowed *uint32
	if runtime.GOOS != "windows" {
		ownerUID, ownerOK := helper.FileOwnerUID(*tokenFile)
		switch {
		case *allowUID >= 0:
			uid := uint32(*allowUID)
			allowed = &uid
		case ownerOK:
			allowed = &ownerUID
		default:
			logger.Warn("cannot determine token file owner; set --allow-uid to restrict callers")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServer(ctx, runOptions{
		stateDir: *stateDir, endpoint: *endpoint, conduit: *conduit, tokenFile: *tokenFile,
		allowedUID: allowed, allowedSIDs: allowedSIDs, logger: logger,
	})
}

// runServer owns the privileged capture server lifecycle for both the console
// run command and the Windows service mode.
func runServer(ctx context.Context, opts runOptions) error {
	token, err := readToken(opts.tokenFile)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(token))
	if err := os.MkdirAll(opts.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	_ = os.Chmod(opts.stateDir, 0o700)
	if err := helper.RequirePrivileges(); err != nil {
		return err
	}

	// Bind the control endpoint first: it acts as the single-instance lock and
	// prevents a second helper from recovering/removing a live capture.
	ln, err := helper.ListenControl(opts.endpoint, opts.allowedUID, opts.allowedSIDs)
	if err != nil {
		return fmt.Errorf("listen control endpoint: %w", err)
	}
	defer ln.Close()

	srv, err := helper.New(helper.Config{
		StateDir: opts.stateDir, ConduitPath: opts.conduit, TokenHash: sum[:],
		AllowedUID: opts.allowedUID, AllowedSIDs: opts.allowedSIDs,
		Version: version.Version, Platform: runtime.GOOS, Logger: opts.logger,
	})
	if err != nil {
		return err
	}
	if err := srv.Recover(ctx); err != nil {
		return fmt.Errorf("recover stale capture: %w", err)
	}
	opts.logger.Info("tporter net-helper started", "endpoint", opts.endpoint, "conduit", opts.conduit, "version", version.Version)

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
	opts.logger.Info("tporter net-helper stopped")
	return nil
}

// newLogger writes to stderr and, when requested, an append-only log file. The
// standard library logger is redirected too because wintun-go logs through it.
func newLogger(level slog.Level, logFile string, alsoStderr bool) (*slog.Logger, error) {
	var writer io.Writer = os.Stderr
	if logFile != "" {
		if err := os.MkdirAll(filepath.Dir(logFile), 0o700); err != nil {
			return nil, fmt.Errorf("create log directory: %w", err)
		}
		file, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open log file: %w", err)
		}
		if alsoStderr {
			writer = io.MultiWriter(os.Stderr, file)
		} else {
			writer = file
		}
	}
	log.SetOutput(writer)
	return slog.New(slog.NewTextHandler(writer, &slog.HandlerOptions{Level: level})), nil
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
	if err := validateTokenFilePermissions(path, info); err != nil {
		return "", err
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
