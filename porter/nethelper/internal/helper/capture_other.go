//go:build !linux && !darwin

package helper

import (
	"errors"
	"net"
	"net/netip"
)

func RequirePrivileges() error {
	return errors.New("net-helper: TUN capture is not implemented on this platform in this build")
}

func createCapture(cfg *captureConfig) (*capture, error) {
	return nil, RequirePrivileges()
}

func cleanupOwned(iface, vip string, routes, targetRoutes []string) error { return nil }

func peerUID(conn net.Conn) (uint32, bool) { return 0, false }

// capture is a placeholder so platform-neutral files compile on macOS/Windows;
// startCapture always fails there until the platform backend is implemented.
type capture struct{}

func (c *capture) Name() string                { return "" }
func (c *capture) Read(p []byte) (int, error)  { return 0, RequirePrivileges() }
func (c *capture) Write(p []byte) (int, error) { return 0, RequirePrivileges() }
func (c *capture) Close() error                { return nil }
func (c *capture) ClearTargetRoutes()          {}
func (c *capture) AddTargetRoute(addr netip.Addr) error {
	return RequirePrivileges()
}
func (c *capture) TargetRoutes() []string { return nil }

func FileOwnerUID(path string) (uint32, bool) { return 0, false }
