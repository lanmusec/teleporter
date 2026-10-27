//go:build !linux && !darwin && !windows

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

func cleanupOwned(iface, vip string, routes, accessGrantRoutes []string) error { return nil }

func peerUID(conn net.Conn) (uint32, bool) { return 0, false }

// capture is a placeholder so platform-neutral files compile on macOS/Windows;
// startCapture always fails there until the platform backend is implemented.
type capture struct{}

func (c *capture) Name() string                { return "" }
func (c *capture) Read(p []byte) (int, error)  { return 0, RequirePrivileges() }
func (c *capture) Write(p []byte) (int, error) { return 0, RequirePrivileges() }
func (c *capture) Close() error                { return nil }
func (c *capture) ClearAccessGrantRoutes()     {}
func (c *capture) AddAccessGrantRoute(addr netip.Addr) error {
	return RequirePrivileges()
}
func (c *capture) AccessGrantRoutes() []string { return nil }

func FileOwnerUID(path string) (uint32, bool) { return 0, false }
