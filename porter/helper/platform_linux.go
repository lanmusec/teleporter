//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func defaultPaths() (stateDir, endpoint string, err error) {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", "", herr
		}
		base = filepath.Join(home, ".config")
	}
	stateDir = filepath.Join(base, "tporter", "helper")
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = stateDir
	}
	endpoint = filepath.Join(runtimeDir, "tporter-helper.sock")
	return stateDir, endpoint, nil
}

func defaultTokenDir(string) string { return "" }

func platformName() string { return "linux" }

func socketMode() os.FileMode { return 0o600 }

func installPlatform(string) error {
	return fmt.Errorf("per-user helper installation is managed by the tporter app")
}

func uninstallPlatform() error {
	return fmt.Errorf("per-user helper removal is managed by the tporter app")
}
