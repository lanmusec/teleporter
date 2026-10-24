//go:build linux

package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	linuxBinaryPath = "/usr/local/lib/tporter/tporter-net-helper"
	linuxUnitPath   = "/etc/systemd/system/tporter-nethelper.service"
	linuxUnitName   = "tporter-nethelper.service"
)

func Install(opts InstallOptions) error {
	if !isPrivileged() {
		return errPermission("installation")
	}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return errUnsupported("系统缺少 systemd，无法安装 TUN 特权组件")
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
	if err := os.MkdirAll(linuxStateDir, 0o700); err != nil {
		return fmt.Errorf("create net-helper state directory: %w", err)
	}
	_ = os.Chmod(linuxStateDir, 0o700)
	tokenDir := filepath.Join(linuxStateDir, "tokens")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	sum := sha256.Sum256(token)
	tokenPath := filepath.Join(tokenDir, strconv.FormatUint(uint64(stat.Uid), 10))
	if err := writeFileAtomic(tokenPath, []byte(hex.EncodeToString(sum[:])), 0o600); err != nil {
		return fmt.Errorf("write net-helper token: %w", err)
	}

	// Stop the old service before replacing its executable. SIGTERM makes the
	// helper restore routes and DNS before exiting.
	_ = exec.Command(systemctl, "stop", linuxUnitName).Run()
	if err := copyFileAtomic(source, linuxBinaryPath, 0o755); err != nil {
		return err
	}
	_ = os.Chown(linuxBinaryPath, 0, 0)
	if err := writeFileAtomic(linuxUnitPath, []byte(linuxUnit()), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	_ = os.Chown(linuxUnitPath, 0, 0)
	if out, err := exec.Command(systemctl, "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w: %s", err, string(out))
	}
	if out, err := exec.Command(systemctl, "enable", linuxUnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable: %w: %s", err, string(out))
	}
	if out, err := exec.Command(systemctl, "restart", linuxUnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart: %w: %s", err, string(out))
	}
	return waitForUnixEndpoint(linuxSocket, 20*time.Second)
}

func Uninstall() error {
	if !isPrivileged() {
		return errPermission("removal")
	}
	if journalPresent(linuxStateDir) {
		return errors.New("TUN capture is still applied or has an unresolved conflict; restore it before removing the helper")
	}
	systemctl, err := exec.LookPath("systemctl")
	if err == nil {
		_ = exec.Command(systemctl, "disable", "--now", linuxUnitName).Run()
	}
	for _, path := range []string{linuxUnitPath, linuxBinaryPath, linuxSocket} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	if err := os.RemoveAll(linuxStateDir); err != nil {
		return fmt.Errorf("remove net-helper state: %w", err)
	}
	if systemctl != "" {
		_ = exec.Command(systemctl, "daemon-reload").Run()
	}
	return nil
}

func linuxUnit() string {
	return `[Unit]
Description=tporter TUN net-helper
Documentation=https://github.com/lanmusec/teleporter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + linuxBinaryPath + ` run
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`
}
