//go:build !windows

package main

import (
	"fmt"
	"os"
)

func validateTokenFilePermissions(path string, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("token file %s must not be accessible by group/others (mode %o)", path, info.Mode().Perm())
	}
	return nil
}
