//go:build windows

package winsvc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type InstallOptions struct {
	Root        string
	ServiceName string
	SourceDir   string
	Version     string
	AllowedSIDs []string
	RemoveSIDs  []string
	ControlPipe string
	ConduitBase string
	Force       bool
}

// Install copies the helper into a protected ProgramData directory, creates or
// updates the LocalSystem service, starts it, and verifies its version.
func Install(opts InstallOptions) error {
	root, err := NormalizeRoot(opts.Root)
	if err != nil {
		return err
	}
	name := opts.ServiceName
	if name == "" {
		name = ServiceName
	}
	if err := ValidateServiceName(name); err != nil {
		return err
	}
	if err := RequireAdmin(); err != nil {
		return err
	}
	source, err := installSource(opts.SourceDir)
	if err != nil {
		return err
	}
	if err := verifyInstallSource(source); err != nil {
		return err
	}
	cfg, err := loadOrCreateConfig(root)
	if err != nil {
		return err
	}
	hadSIDs := len(cfg.AllowedSIDs) > 0 || len(opts.AllowedSIDs) > 0
	cfg.AllowedSIDs, err = UpdateAllowedSIDs(cfg.AllowedSIDs, opts.AllowedSIDs, opts.RemoveSIDs)
	if err != nil {
		return err
	}
	// NSIS runs elevated as the installing user; grant that account access by
	// default so the app does not need a second UAC prompt on first use.
	if !hadSIDs {
		if sid, sidErr := currentProcessUserSID(); sidErr == nil {
			cfg.AllowedSIDs = []string{sid}
		}
	}
	if opts.ControlPipe != "" {
		cfg.ControlPipe = opts.ControlPipe
	}
	if opts.ConduitBase != "" {
		cfg.ConduitBase = opts.ConduitBase
	}
	if err := validatePipeConfig(cfg); err != nil {
		return err
	}

	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("create helper root: %w", err)
	}
	if err := secureDir(root); err != nil {
		return err
	}
	if err := os.MkdirAll(BinaryDir(root), 0o700); err != nil {
		return fmt.Errorf("create helper binary directory: %w", err)
	}
	if err := secureDir(BinaryDir(root)); err != nil {
		return err
	}
	if err := os.MkdirAll(StateDir(root), 0o700); err != nil {
		return fmt.Errorf("create helper state directory: %w", err)
	}
	if err := secureDir(StateDir(root)); err != nil {
		return err
	}

	handle, err := openService(name)
	if err != nil {
		return err
	}
	if handle != nil {
		defer handle.Close()
		config, err := handle.s.Config()
		if err != nil {
			return fmt.Errorf("read service config: %w", err)
		}
		if !serviceOwned(root, config.BinaryPathName) && !opts.Force {
			return fmt.Errorf("service %s is not managed by this helper (%s); use --force", name, config.BinaryPathName)
		}
		if err := stopService(handle.s); err != nil {
			return err
		}
	}

	if err := copyInstallFiles(source, root); err != nil {
		return err
	}
	if err := ensureTokenFile(TokenFile(root), cfg.AllowedSIDs); err != nil {
		return err
	}
	if err := ensureLogFile(LogFile(root), cfg.AllowedSIDs); err != nil {
		return err
	}
	if err := SaveServiceConfig(root, cfg); err != nil {
		return err
	}

	if handle == nil {
		manager, err := mgr.Connect()
		if err != nil {
			return fmt.Errorf("connect service manager: %w", err)
		}
		defer manager.Disconnect()
		service, err := createService(manager, name, root)
		if err != nil {
			return err
		}
		handle = &serviceHandle{s: service}
		defer handle.Close()
	}
	if err := configureService(handle.s, name, root); err != nil {
		return err
	}
	if err := startService(handle.s); err != nil {
		return fmt.Errorf("start service: %w (log: %s)", err, LogFile(root))
	}
	if err := waitForHelper(cfg.ControlPipe, opts.Version, 45*time.Second); err != nil {
		return fmt.Errorf("service did not become ready: %w (log: %s)", err, LogFile(root))
	}
	return nil
}

func installSource(explicit string) (string, error) {
	source := strings.TrimSpace(explicit)
	if source == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		source = filepath.Dir(exe)
	}
	return filepath.Abs(source)
}

func loadOrCreateConfig(root string) (ServiceConfig, error) {
	cfg, err := LoadServiceConfig(root)
	if errors.Is(err, os.ErrNotExist) {
		return DefaultServiceConfig(), nil
	}
	return cfg, err
}

func validatePipeConfig(cfg ServiceConfig) error {
	for _, endpoint := range []string{cfg.ControlPipe, cfg.ConduitBase} {
		if !strings.HasPrefix(strings.ToLower(endpoint), `\\.\pipe\`) {
			return fmt.Errorf("%q is not a named pipe endpoint", endpoint)
		}
		if len(endpoint) > 256 {
			return fmt.Errorf("named pipe endpoint is too long: %q", endpoint)
		}
	}
	return nil
}

type wintunMeta struct {
	Version string `json:"version"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
}

func verifyInstallSource(source string) error {
	helperPath := filepath.Join(source, "tporter-net-helper.exe")
	if info, err := os.Stat(helperPath); err != nil || info.IsDir() {
		return fmt.Errorf("helper binary not found: %s", helperPath)
	}
	dllPath := filepath.Join(source, "wintun.dll")
	dll, err := os.ReadFile(dllPath)
	if err != nil {
		return fmt.Errorf("read wintun.dll: %w", err)
	}
	metaRaw, err := os.ReadFile(filepath.Join(source, "wintun.json"))
	if err != nil {
		return fmt.Errorf("read wintun.json: %w", err)
	}
	var meta wintunMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return fmt.Errorf("parse wintun.json: %w", err)
	}
	sum := sha256.Sum256(dll)
	got := hex.EncodeToString(sum[:])
	if meta.SHA256 == "" || !strings.EqualFold(got, meta.SHA256) {
		return fmt.Errorf("wintun.dll SHA256 mismatch: expected %s, got %s", meta.SHA256, got)
	}
	if meta.Arch != runtime.GOARCH {
		return fmt.Errorf("wintun.dll arch %q does not match helper arch %q", meta.Arch, runtime.GOARCH)
	}
	return nil
}

func copyInstallFiles(source, root string) error {
	files := []struct {
		src string
		dst string
	}{
		{filepath.Join(source, "tporter-net-helper.exe"), BinaryPath(root)},
		{filepath.Join(source, "wintun.dll"), filepath.Join(BinaryDir(root), "wintun.dll")},
		{filepath.Join(source, "wintun.json"), filepath.Join(BinaryDir(root), "wintun.json")},
		{filepath.Join(source, "WINTUN-LICENSE.txt"), filepath.Join(BinaryDir(root), "WINTUN-LICENSE.txt")},
	}
	for _, item := range files {
		if err := copyFile(item.src, item.dst); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(source, target string) error {
	if samePath(source, target) {
		return nil
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("read %s: %w", source, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".copy-*.tmp")
	if err != nil {
		return fmt.Errorf("create %s: %w", target, err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, target); err != nil {
		return fmt.Errorf("replace %s: %w (is the service still running?)", target, err)
	}
	return secureAdminFile(target)
}

func samePath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	return errA == nil && errB == nil && strings.EqualFold(absA, absB)
}

func currentProcessUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

func ensureTokenFile(path string, allowedSIDs []string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(hex.EncodeToString(raw[:])+"\n"), 0o600); err != nil {
			return fmt.Errorf("create helper token: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("inspect helper token: %w", err)
	}
	return secureUserReadFile(path, allowedSIDs)
}

func ensureLogFile(path string, allowedSIDs []string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create helper log: %w", err)
	}
	if err := file.Close(); err != nil {
		return err
	}
	return secureUserReadFile(path, allowedSIDs)
}

type serviceHandle struct {
	s *mgr.Service
}

func openService(name string) (*serviceHandle, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect service manager: %w", err)
	}
	service, err := manager.OpenService(name)
	if err != nil {
		_ = manager.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil
		}
		return nil, fmt.Errorf("open service %s: %w", name, err)
	}
	_ = manager.Disconnect()
	return &serviceHandle{s: service}, nil
}

func (h *serviceHandle) Close() {
	if h != nil && h.s != nil {
		_ = h.s.Close()
	}
}

func createService(manager *mgr.Mgr, name, root string) (*mgr.Service, error) {
	config := mgr.Config{
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  displayName,
		Description:  description,
	}
	service, err := manager.CreateService(name, BinaryPath(root), config, "service", "--root", root, "--service-name", name)
	if err != nil {
		return nil, fmt.Errorf("create service %s: %w", name, err)
	}
	return service, nil
}

func configureService(service *mgr.Service, name, root string) error {
	config := mgr.Config{
		ServiceType:    windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:      mgr.StartAutomatic,
		ErrorControl:   mgr.ErrorNormal,
		DisplayName:    displayName,
		Description:    description,
		BinaryPathName: ImagePath(root, name),
	}
	if err := service.UpdateConfig(config); err != nil {
		return fmt.Errorf("update service config: %w", err)
	}
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := service.SetRecoveryActions(actions, 86400); err != nil {
		return fmt.Errorf("set service recovery actions: %w", err)
	}
	_ = service.SetRecoveryActionsOnNonCrashFailures(true)
	return nil
}

func stopService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query service: %w", err)
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State == svc.Running || status.State == svc.Paused {
		if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop service: %w", err)
		}
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query service: %w", err)
		}
		if status.State == svc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("service did not stop within 30 seconds")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func startService(service *mgr.Service) error {
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

func serviceOwned(root, imagePath string) bool {
	return strings.Contains(strings.ToLower(imagePath), strings.ToLower(BinaryPath(root)))
}

func waitForHelper(endpoint, version string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		hello, err := ProbeHelper(endpoint, version, 2*time.Second)
		if err == nil {
			if version != "" && hello.Version != version {
				return fmt.Errorf("running helper version %q, expected %q", hello.Version, version)
			}
			return nil
		}
		lastErr = err
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("helper control pipe %s did not become ready: %w", endpoint, lastErr)
}
