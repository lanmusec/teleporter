//go:build windows

package main

import "os"

// validateTokenFilePermissions is a no-op on Windows: the service installer
// applies an explicit DACL to the token file, and the pipe DACL is the control
// boundary.
func validateTokenFilePermissions(string, os.FileInfo) error { return nil }
