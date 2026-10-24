//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/Microsoft/go-winio"
)

func defaultPaths() (stateDir, endpoint string, err error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", "", err
	}
	stateDir = filepath.Join(base, "tporter", "helper")
	// Windows endpoint 是随机 named pipe，启动后写入 endpoint.json 供 app 读取。
	return stateDir, "", nil
}

func defaultTokenDir(string) string { return "" }

func platformName() string { return "windows" }

func listenPlatform(requested string) (net.Listener, string, error) {
	if requested == "" {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		requested = `\\.\pipe\tporter-helper-` + hex.EncodeToString(b[:])
	}
	ln, err := winio.ListenPipe(requested, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;OW)",
	})
	if err != nil {
		return nil, "", fmt.Errorf("helper: listen pipe %s: %w", requested, err)
	}
	return ln, requested, nil
}

func installPlatform(string) error {
	return fmt.Errorf("per-user helper installation is managed by the tporter app")
}

func uninstallPlatform() error {
	return fmt.Errorf("per-user helper removal is managed by the tporter app")
}
