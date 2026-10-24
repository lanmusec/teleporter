//go:build windows

package platform

import (
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/lanmusec/teleporter/shared/version"
)

const (
	windowsHelperServiceName = "TporterNetHelper"
	windowsHelperDisplayName = "tporter TUN net-helper"
	windowsHelperDescription = "Captures gateway egress traffic for tporter TUN mode."
)

func Install(opts InstallOptions) error {
	if !isPrivileged() {
		return errPermission("installation")
	}
	token, err := os.ReadFile(opts.TokenFile)
	if err != nil {
		return fmt.Errorf("read token file: %w", err)
	}
	if len(token) < 16 {
		return errors.New("net-helper token is missing or too short")
	}
	ownerSID, err := fileOwnerSID(opts.TokenFile)
	if err != nil {
		return fmt.Errorf("read token file owner: %w", err)
	}
	peer := strings.TrimSpace(opts.Peer)
	if peer != "" && !strings.EqualFold(peer, ownerSID) {
		return errors.New("token file owner does not match --peer")
	}
	if _, err := windows.StringToSid(ownerSID); err != nil {
		return fmt.Errorf("token file owner is not a valid SID: %w", err)
	}
	source, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate net-helper executable: %w", err)
	}
	wintun, err := wintunSource(opts.WintunDLL, source)
	if err != nil {
		return err
	}

	base := windowsInstallBase()
	if err := os.MkdirAll(base, 0o700); err != nil {
		return fmt.Errorf("create net-helper directory: %w", err)
	}
	if err := secureDirectory(base); err != nil {
		return fmt.Errorf("restrict net-helper directory permissions: %w", err)
	}
	stateDir := filepath.Join(base, "state")
	tokenDir := filepath.Join(stateDir, "tokens")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	sum := sha256.Sum256(token)
	tokenPath := filepath.Join(tokenDir, ownerSID)
	if err := writeFileAtomic(tokenPath, []byte(hex.EncodeToString(sum[:])), 0o600); err != nil {
		return fmt.Errorf("write net-helper token: %w", err)
	}

	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect service manager: %w", err)
	}
	defer manager.Disconnect()
	// Stop and remove the old service before replacing the executable. The
	// stop also asks the old helper to restore routes and DNS.
	if err := stopAndDeleteService(manager); err != nil {
		return err
	}

	versionDir := filepath.Join(base, installVersionDir())
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		return fmt.Errorf("create net-helper version directory: %w", err)
	}
	exePath := filepath.Join(versionDir, "tporter-net-helper.exe")
	if err := copyFileAtomic(source, exePath, 0o755); err != nil {
		return fmt.Errorf("install net-helper executable: %w", err)
	}
	if err := copyFileAtomic(wintun, filepath.Join(versionDir, "wintun.dll"), 0o644); err != nil {
		return fmt.Errorf("install wintun.dll: %w", err)
	}
	service, err := createHelperService(manager, exePath)
	if err != nil {
		return err
	}
	startErr := startService(service)
	_ = service.Close()
	if startErr != nil {
		return startErr
	}
	paths, err := DefaultPaths()
	if err != nil {
		return err
	}
	if err := waitForPipe(paths.Endpoint, 20*time.Second); err != nil {
		return err
	}
	pruneOldVersions(base, versionDir)
	return nil
}

func Uninstall() error {
	if !isPrivileged() {
		return errPermission("removal")
	}
	paths, err := DefaultPaths()
	if err != nil {
		return err
	}
	if journalPresent(paths.StateDir) {
		return errors.New("TUN capture is still applied or has an unresolved conflict; restore it before removing the helper")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect service manager: %w", err)
	}
	service, openErr := manager.OpenService(windowsHelperServiceName)
	if openErr == nil {
		stopErr := stopService(service)
		if stopErr == nil {
			if deleteErr := service.Delete(); deleteErr != nil && !errors.Is(deleteErr, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
				stopErr = fmt.Errorf("delete net-helper service: %w", deleteErr)
			}
		}
		_ = service.Close()
		_ = manager.Disconnect()
		if stopErr != nil {
			return stopErr
		}
	} else {
		_ = manager.Disconnect()
		if !errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return fmt.Errorf("open net-helper service: %w", openErr)
		}
	}
	if err := os.RemoveAll(windowsInstallBase()); err != nil {
		return fmt.Errorf("remove net-helper files: %w", err)
	}
	return nil
}

func fileOwnerSID(path string) (string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	if sd == nil {
		return "", errors.New("token file has no security descriptor")
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil {
		return "", errors.New("token file has no owner")
	}
	return owner.String(), nil
}

// secureDirectory restricts the helper directory to SYSTEM and Administrators.
// The state holds the journal and token hashes, neither of which a standard
// user needs to read.
func secureDirectory(path string) error {
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(systemSID)
	pinner.Pin(adminSID)
	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(adminSID),
			},
		},
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

func stopAndDeleteService(manager *mgr.Mgr) error {
	service, err := manager.OpenService(windowsHelperServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return fmt.Errorf("open net-helper service: %w", err)
	}
	defer service.Close()
	if err := stopService(service); err != nil {
		return err
	}
	if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("delete net-helper service: %w", err)
	}
	return nil
}

func stopService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query net-helper service: %w", err)
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, err := service.Control(svc.Stop); err != nil &&
			!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
			!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
			return fmt.Errorf("stop net-helper service: %w", err)
		}
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query net-helper service: %w", err)
		}
		if status.State == svc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("net-helper service did not stop within 30s (state %d)", status.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func createHelperService(manager *mgr.Mgr, exePath string) (*mgr.Service, error) {
	config := mgr.Config{
		StartType:   mgr.StartAutomatic,
		DisplayName: windowsHelperDisplayName,
		Description: windowsHelperDescription,
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		service, err := manager.CreateService(windowsHelperServiceName, exePath, config, "run")
		if err == nil {
			return service, nil
		}
		if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) || time.Now().After(deadline) {
			return nil, fmt.Errorf("create net-helper service: %w", err)
		}
		// A deleted service stays marked for deletion until the SCM releases
		// the last handle; retry briefly so reinstall is not racy.
		time.Sleep(200 * time.Millisecond)
	}
}

func startService(service *mgr.Service) error {
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start net-helper service: %w", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query net-helper service: %w", err)
		}
		switch status.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			return errors.New("net-helper service stopped during startup")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("net-helper service did not start within 20s (state %d)", status.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func wintunSource(explicit, helperExe string) (string, error) {
	path := strings.TrimSpace(explicit)
	if path == "" {
		path = filepath.Join(filepath.Dir(helperExe), "wintun.dll")
	}
	if !strings.EqualFold(filepath.Base(path), "wintun.dll") {
		return "", errors.New("--wintun must point to the official wintun.dll")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read wintun.dll: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("wintun.dll is not a regular file")
	}
	return path, nil
}

// installVersionDir keeps concurrent app versions from replacing a running
// helper binary. It is sanitized because it is a path component.
func installVersionDir() string {
	raw := strings.TrimSpace(version.Version)
	if raw == "" {
		raw = "dev"
	}
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		out = "dev"
	}
	if strings.EqualFold(out, "state") || windowsReservedName(out) {
		out = "v" + out
	}
	return out
}

func windowsReservedName(name string) bool {
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return base[3] >= '1' && base[3] <= '9'
	}
	return false
}

// pruneOldVersions removes version directories left by earlier installs. Only
// the currently started version may be running.
func pruneOldVersions(base, keep string) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(base, entry.Name())
		if entry.Name() == "state" || path == keep {
			continue
		}
		_ = os.RemoveAll(path)
	}
}
