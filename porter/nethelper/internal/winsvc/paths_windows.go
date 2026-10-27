//go:build windows

// Package winsvc installs and runs the tporter net-helper as a LocalSystem
// service. The installed binary lives under a protected ProgramData directory
// so the service never runs from a user-writable location.
package winsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	ServiceName = "tporter-net-helper"
	ControlPipe = `\\.\pipe\tporter-nethelper-control`
	ConduitBase = `\\.\pipe\tporter-nethelper-conduit`

	displayName = "tporter network capture helper"
	description = "Creates the tporter overlay capture device and routes for the local user."
)

func DefaultRoot() string {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "tporter", "net-helper")
}

func DefaultStateDir() string    { return StateDir(DefaultRoot()) }
func DefaultControlPipe() string { return ControlPipe }
func DefaultConduitBase() string { return ConduitBase }
func DefaultTokenFile() string   { return TokenFile(DefaultRoot()) }

func BinaryDir(root string) string  { return filepath.Join(root, "bin") }
func BinaryPath(root string) string { return filepath.Join(BinaryDir(root), "tporter-net-helper.exe") }
func StateDir(root string) string   { return filepath.Join(root, "state") }
func TokenFile(root string) string  { return filepath.Join(root, "token") }
func LogFile(root string) string    { return filepath.Join(root, "nethelper.log") }
func ConfigPath(root string) string { return filepath.Join(root, "service.json") }

// NormalizeRoot makes root absolute and refuses the filesystem root itself.
func NormalizeRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		root = DefaultRoot()
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	volume := filepath.VolumeName(abs)
	if abs == volume+string(filepath.Separator) {
		return "", errors.New("refusing to use a filesystem root as the helper root")
	}
	return abs, nil
}

// ValidateServiceName keeps service names to characters that do not need
// command-line escaping.
func ValidateServiceName(name string) error {
	if name == "" {
		return errors.New("service name is required")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.':
		default:
			return fmt.Errorf("invalid service name %q", name)
		}
	}
	return nil
}

// ImagePath returns the quoted service command line.
func ImagePath(root, name string) string {
	parts := []string{
		syscall.EscapeArg(BinaryPath(root)),
		syscall.EscapeArg("service"),
		syscall.EscapeArg("--root"), syscall.EscapeArg(root),
		syscall.EscapeArg("--service-name"), syscall.EscapeArg(name),
	}
	return strings.Join(parts, " ")
}
