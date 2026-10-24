//go:build !windows

package main

import "context"

// runPlatformService is a no-op on Unix; the helper is started by launchd or
// systemd and handles SIGTERM through runCommand.
func runPlatformService(func(context.Context) error) (bool, error) { return false, nil }
