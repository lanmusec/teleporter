//go:build windows

package gateway

import "errors"

type stateLock struct{}

func acquireStateLock(string) (*stateLock, error) {
	return nil, errors.New("tgateway is supported on Linux only")
}

func (l *stateLock) Close() error { return nil }
