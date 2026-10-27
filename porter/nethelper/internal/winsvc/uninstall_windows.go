//go:build windows

package winsvc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/helper"
	"golang.org/x/sys/windows"
)

type UninstallOptions struct {
	Root        string
	ServiceName string
	Force       bool
}

// Uninstall stops and deletes the service, removes a stale capture, and clears
// the helper root. When invoked from the installed root binary itself, the
// running executable and its directory are left for the NSIS uninstaller.
func Uninstall(opts UninstallOptions) error {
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
		if err := handle.s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return fmt.Errorf("delete service: %w", err)
		}
	}

	if err := helper.CleanupState(StateDir(root)); err != nil {
		return fmt.Errorf("cleanup stale capture: %w", err)
	}
	self, _ := os.Executable()
	if self != "" && within(root, self) {
		_ = os.RemoveAll(StateDir(root))
		_ = os.Remove(TokenFile(root))
		_ = os.Remove(ConfigPath(root))
		_ = os.Remove(LogFile(root))
		_ = os.Remove(LogFile(root) + ".1")
		return nil
	}
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := os.RemoveAll(root); err != nil {
		return fmt.Errorf("remove helper root: %w", err)
	}
	return nil
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
