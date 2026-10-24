//go:build darwin

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	launchdLabel  = "io.lanmusec.teleporter.helper"
	installBinary = "/Library/PrivilegedHelperTools/" + launchdLabel
	installPlist  = "/Library/LaunchDaemons/" + launchdLabel + ".plist"
	installLog    = "/Library/Logs/" + launchdLabel + ".log"
	installSocket = "/var/run/" + launchdLabel + ".sock"
	launchctlPath = "/bin/launchctl"
)

func installPlatform(tokenFile string) error {
	if os.Geteuid() != 0 {
		return errors.New("install must run as root")
	}
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return fmt.Errorf("read token file: %w", err)
	}
	if len(token) < 16 {
		return errors.New("helper token is missing or too short")
	}
	info, err := os.Stat(tokenFile)
	if err != nil {
		return fmt.Errorf("stat token file: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid == 0 {
		return errors.New("token file must belong to a non-root user")
	}
	source, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate helper executable: %w", err)
	}
	source, err = filepath.EvalSymlinks(source)
	if err != nil {
		return fmt.Errorf("resolve helper executable: %w", err)
	}
	if err := os.MkdirAll(darwinStateDir, 0o700); err != nil {
		return fmt.Errorf("create helper state directory: %w", err)
	}
	_ = os.Chmod(darwinStateDir, 0o700)
	tokenDir := filepath.Join(darwinStateDir, "tokens")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	sum := sha256.Sum256(token)
	tokenPath := filepath.Join(tokenDir, strconv.FormatUint(uint64(stat.Uid), 10))
	if err := writeFileAtomic(tokenPath, []byte(hex.EncodeToString(sum[:])), 0o600); err != nil {
		return fmt.Errorf("write helper token: %w", err)
	}
	if err := installBinaryFile(source, installBinary); err != nil {
		return err
	}
	if err := writeFileAtomic(installPlist, []byte(daemonPlist()), 0o644); err != nil {
		return fmt.Errorf("write launch daemon plist: %w", err)
	}
	_ = os.Chown(installPlist, 0, 0)
	if err := restartDaemon(); err != nil {
		return err
	}
	return waitForSocket(installSocket, 20*time.Second)
}

// restartDaemon 重新加载 LaunchDaemon。旧 helper 收到 SIGTERM 后要先恢复系统代理
// 才会退出，这期间 launchd 仍持有该 job，紧接着 bootstrap 会返回
// "Bootstrap failed: 5: Input/output error"。因此先等旧 job 与旧进程退出，
// 再用退避重试 bootstrap。
func restartDaemon() error {
	oldPID := readEndpointPID()
	_ = exec.Command(launchctlPath, "bootout", "system/"+launchdLabel).Run()
	if err := waitForHelperStop(oldPID); err != nil {
		return err
	}
	// 旧进程退出时会删除该文件；强杀时可能残留，先清理避免读取到过期 PID。
	_ = os.Remove(filepath.Join(darwinStateDir, "endpoint.json"))

	deadline := time.Now().Add(20 * time.Second)
	backoff := 100 * time.Millisecond
	var lastErr error
	for {
		out, err := exec.Command(launchctlPath, "bootstrap", "system", installPlist).CombinedOutput()
		if err == nil || daemonLoaded() {
			break
		}
		lastErr = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		if time.Now().After(deadline) {
			return fmt.Errorf("bootstrap helper daemon: %w", lastErr)
		}
		time.Sleep(backoff)
		if backoff < time.Second {
			if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
		}
	}
	_ = exec.Command(launchctlPath, "enable", "system/"+launchdLabel).Run()
	return nil
}

// waitForHelperStop 等待旧 job 卸载且旧进程退出；超时后强杀旧进程，
// 尚未完成的系统代理恢复由新 helper 启动时的 journal 恢复接续。
func waitForHelperStop(pid int) error {
	deadline := time.Now().Add(20 * time.Second)
	killed := false
	for {
		if !daemonLoaded() && !processAlive(pid) {
			return nil
		}
		if time.Now().After(deadline) {
			if !killed && processAlive(pid) {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				killed = true
				deadline = time.Now().Add(2 * time.Second)
				continue
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if daemonLoaded() {
		return errors.New("helper daemon is still loaded after bootout")
	}
	if processAlive(pid) {
		return fmt.Errorf("helper process %d did not exit", pid)
	}
	return nil
}

func daemonLoaded() bool {
	return exec.Command(launchctlPath, "print", "system/"+launchdLabel).Run() == nil
}

func readEndpointPID() int {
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

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func uninstallPlatform() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root")
	}
	j, err := newJournalStore(darwinStateDir).Load()
	if err != nil {
		return err
	}
	if j != nil {
		return errors.New("system proxy is still active; disable it before removing the helper")
	}
	_ = exec.Command(launchctlPath, "bootout", "system/"+launchdLabel).Run()
	for _, path := range []string{installPlist, installBinary, installSocket} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	if err := os.RemoveAll(darwinStateDir); err != nil {
		return fmt.Errorf("remove helper state: %w", err)
	}
	return nil
}

func installBinaryFile(source, dest string) error {
	if source == dest {
		return nil
	}
	in, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open helper binary: %w", err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("create helper directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".tporter-helper-")
	if err != nil {
		return fmt.Errorf("create helper temp: %w", err)
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if _, err := io.Copy(tmp, in); err != nil {
		cleanup()
		return fmt.Errorf("copy helper binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		cleanup()
		return fmt.Errorf("chmod helper binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close helper binary: %w", err)
	}
	if err := os.Chown(name, 0, 0); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("chown helper binary: %w", err)
	}
	if err := os.Rename(name, dest); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("install helper binary: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tporter-tmp-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func daemonPlist() string {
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
`, launchdLabel, installBinary, installLog, installLog)
}

// waitForSocket 等待 helper 真正接受连接。只检查文件存在会把上次强杀留下的
// 陈旧 socket 误判为就绪。
func waitForSocket(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("unix", path, 250*time.Millisecond); err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("helper socket did not become ready at %s", path)
}
