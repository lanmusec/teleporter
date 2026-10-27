//go:build !windows

package main

import "errors"

func runServiceCommand([]string) error {
	return errors.New("Windows service commands are only available on Windows")
}

func runInstallServiceCommand([]string) error {
	return errors.New("Windows service commands are only available on Windows")
}

func runUninstallServiceCommand([]string) error {
	return errors.New("Windows service commands are only available on Windows")
}
