//go:build darwin

package main

import (
	"os"
	"path/filepath"
)

const darwinStateDir = "/var/db/io.lanmusec.teleporter.helper"

func defaultPaths() (stateDir, endpoint string, err error) {
	return darwinStateDir, "/var/run/io.lanmusec.teleporter.helper.sock", nil
}

func defaultTokenDir(stateDir string) string {
	if os.Geteuid() != 0 {
		return ""
	}
	return filepath.Join(stateDir, "tokens")
}

func platformName() string { return "macos" }

func socketMode() os.FileMode { return 0o666 }
