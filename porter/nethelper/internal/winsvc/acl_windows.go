//go:build windows

package winsvc

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

func secureDir(path string) error {
	return applyDACL(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

func secureAdminFile(path string) error {
	return applyDACL(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)")
}

func secureUserReadFile(path string, allowedSIDs []string) error {
	var b strings.Builder
	b.WriteString("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	for _, sid := range allowedSIDs {
		if strings.TrimSpace(sid) == "" {
			continue
		}
		fmt.Fprintf(&b, "(A;;FR;;;%s)", sid)
	}
	return applyDACL(path, b.String())
}

func applyDACL(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse DACL for %s: %w", path, err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("read DACL for %s: %w", path, err)
	}
	if err := windows.SetNamedSecurityInfo(
		path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		return fmt.Errorf("set DACL on %s: %w", path, err)
	}
	return nil
}
