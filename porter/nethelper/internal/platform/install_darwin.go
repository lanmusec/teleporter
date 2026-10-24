//go:build darwin

package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	darwinLaunchdLabel  = "io.lanmusec.teleporter.nethelper"
	darwinInstallBinary = "/Library/PrivilegedHelperTools/" + darwinLaunchdLabel
	darwinInstallPlist  = "/Library/LaunchDaemons/" + darwinLaunchdLabel + ".plist"
	darwinInstallLog    = "/Library/Logs/" + darwinLaunchdLabel + ".log"
	darwinLaunchctl     = "/bin/launchctl"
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
	info, err := os.Stat(opts.TokenFile)
	if err != nil {
		return fmt.Errorf("stat token file: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid == 0 {
		return errors.New("token file must belong to the non-root user that will use TUN")
	}
	source, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate net-helper executable: %w", err)
	}
	source, err = filepath.EvalSymlinks(source)
	if err != nil {
		return fmt.Errorf("resolve net-helper executable: %w", err)
	}
	if err := os.MkdirAll(darwinStateDir, 0o700); err != nil {
		return fmt.Errorf("create net-helper state directory: %w", err)
	}
	_ = os.Chmod(darwinStateDir, 0o700)
	tokenDir := filepath.Join(darwinStateDir, darwinTokenName)
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	sum := sha256.Sum256(token)
	tokenPath := filepath.Join(tokenDir, strconv.FormatUint(uint64(stat.Uid), 10))
	if err := writeFileAtomic(tokenPath, []byte(hex.EncodeToString(sum[:])), 0o600); err != nil {
		return fmt.Errorf("write net-helper token: %w", err)
	}
	// 先停止旧 daemon，避免升级时覆盖正在运行的二进制。
	oldPID := darwinEndpointPID()
	_ = exec.Command(darwinLaunchctl, "bootout", "system/"+darwinLaunchdLabel).Run()
	if err := waitForDarwinStop(oldPID); err != nil {
		return err
	}
	if err := copyFileAtomic(source, darwinInstallBinary, 0o755); err != nil {
		return err
	}
	if err := writeFileAtomic(darwinInstallPlist, []byte(darwinDaemonPlist()), 0o644); err != nil {
		return fmt.Errorf("write launch daemon plist: %w", err)
	}
	_ = os.Chown(darwinInstallPlist, 0, 0)
	if err := restartDarwinDaemon(); err != nil {
		return err
	}
	return waitForUnixEndpoint(darwinSocket, 20*time.Second)
}

func Uninstall() error {
	if !isPrivileged() {
		return errPermission("removal")
	}
	if journalPresent(darwinStateDir) {
		return errors.New("TUN capture is still applied or has an unresolved conflict; restore it before removing the helper")
	}
	_ = exec.Command(darwinLaunchctl, "bootout", "system/"+darwinLaunchdLabel).Run()
	for _, path := range []string{darwinInstallPlist, darwinInstallBinary, darwinSocket} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	if err := os.RemoveAll(darwinStateDir); err != nil {
		return fmt.Errorf("remove net-helper state: %w", err)
	}
	return nil
}

func restartDarwinDaemon() error {
	oldPID := darwinEndpointPID()
	_ = exec.Command(darwinLaunchctl, "bootout", "system/"+darwinLaunchdLabel).Run()
	if err := waitForDarwinStop(oldPID); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(darwinStateDir, "endpoint.json"))

	deadline := time.Now().Add(20 * time.Second)
	backoff := 100 * time.Millisecond
	var lastErr error
	for {
		out, err := exec.Command(darwinLaunchctl, "bootstrap", "system", darwinInstallPlist).CombinedOutput()
		if err == nil || darwinDaemonLoaded() {
			break
		}
		lastErr = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		if time.Now().After(deadline) {
			return fmt.Errorf("bootstrap net-helper daemon: %w", lastErr)
		}
		time.Sleep(backoff)
		if backoff *= 2; backoff > time.Second {
			backoff = time.Second
		}
	}
	_ = exec.Command(darwinLaunchctl, "enable", "system/"+darwinLaunchdLabel).Run()
	return nil
}

func waitForDarwinStop(pid int) error {
	deadline := time.Now().Add(20 * time.Second)
	killed := false
	for {
		if !darwinDaemonLoaded() && !darwinProcessAlive(pid) {
			return nil
		}
		if time.Now().After(deadline) {
			if !killed && darwinProcessAlive(pid) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				killed = true
				deadline = time.Now().Add(2 * time.Second)
				continue
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if darwinDaemonLoaded() {
		return errors.New("net-helper daemon is still loaded after bootout")
	}
	if darwinProcessAlive(pid) {
		return fmt.Errorf("net-helper process %d did not exit", pid)
	}
	return nil
}

func darwinDaemonLoaded() bool {
	return exec.Command(darwinLaunchctl, "print", "system/"+darwinLaunchdLabel).Run() == nil
}

func darwinEndpointPID() int {
	raw, err := os.ReadFile(filepath.Join(darwinStateDir, "endpoint.json"))
	if err != nil {
		return 0
	}
	var info struct {
		PID int `json:"pid"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return 0
	}
	return info.PID
}

func darwinProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func darwinDaemonPlist() string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>2</integer>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, darwinLaunchdLabel, darwinInstallBinary, darwinInstallLog, darwinInstallLog)
}
