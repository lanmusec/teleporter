//go:build windows

package winsvc

import (
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"

	"golang.org/x/sys/windows"
)

const maxLogSize = 10 << 20

// OpenLog opens the service log, rotating it at startup when it grows past
// 10 MiB, and grants allowed users read access. The standard library logger is
// redirected too because wintun-go logs to it.
func OpenLog(root string, level slog.Level, allowedSIDs []string) (*slog.Logger, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("create helper root: %w", err)
	}
	if err := secureDir(root); err != nil {
		return nil, err
	}
	path := LogFile(root)
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogSize {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open helper log: %w", err)
	}
	if err := secureUserReadFile(path, allowedSIDs); err != nil {
		_ = file.Close()
		return nil, err
	}
	writer := io.Writer(file)
	log.SetOutput(writer)
	return slog.New(slog.NewTextHandler(writer, &slog.HandlerOptions{Level: level})), nil
}

// RequireAdmin returns an error unless the current process is elevated or
// running as LocalSystem.
func RequireAdmin() error {
	token := windows.GetCurrentProcessToken()
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err == nil {
		if member, memberErr := token.IsMember(adminSID); memberErr == nil && member {
			return nil
		}
	}
	if user, err := token.GetTokenUser(); err == nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return nil
	}
	return fmt.Errorf("administrator privileges are required")
}
