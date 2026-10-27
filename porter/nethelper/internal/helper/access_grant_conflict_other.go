//go:build !linux && !darwin && !windows

package helper

import "errors"

// newLocalConflictChecker is not available on this platform: real access-grant
// addresses cannot be verified safely, so the helper keeps virtual access.
func newLocalConflictChecker(string) (conflictChecker, error) {
	return nil, errors.New("net-helper: access-grant route selection is not implemented on this platform")
}
