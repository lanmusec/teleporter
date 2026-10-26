//go:build linux

package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type capture struct {
	file              *os.File
	name              string
	addr              string
	vip               netip.Addr
	routes            []string
	accessGrantRoutes []string
	once              sync.Once
}

func RequirePrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("net-helper: must run as root")
	}
	info, err := os.Stat("/dev/net/tun")
	if err != nil || info.IsDir() {
		return errors.New("net-helper: /dev/net/tun is not available")
	}
	return nil
}

func createCapture(cfg *captureConfig) (*capture, error) {
	if err := RequirePrivileges(); err != nil {
		return nil, err
	}
	if out, err := exec.Command("ip", "link", "show", "dev", cfg.TunName).CombinedOutput(); err == nil {
		return nil, fmt.Errorf("net-helper: interface %s already exists: %s", cfg.TunName, strings.TrimSpace(string(out)))
	}
	for _, p := range cfg.Routes {
		if out, err := exec.Command("ip", "route", "show", p.String()).CombinedOutput(); err == nil && strings.TrimSpace(string(out)) != "" {
			return nil, fmt.Errorf("net-helper: route %s already exists: %s", p, strings.TrimSpace(string(out)))
		}
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("net-helper: open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(cfg.TunName)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("net-helper: TUNSETIFF %s: %w", cfg.TunName, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	c := &capture{file: os.NewFile(uintptr(fd), "/dev/net/tun"), name: cfg.TunName, addr: cfg.VIP.String() + "/32", vip: cfg.VIP}
	if err := c.setup(cfg); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *capture) setup(cfg *captureConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := runIP(ctx, "link", "set", "dev", c.name, "up", "mtu", fmt.Sprint(cfg.MTU)); err != nil {
		return err
	}
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+c.name+"/disable_ipv6", []byte("1\n"), 0o644)
	if err := runIP(ctx, "addr", "add", c.addr, "dev", c.name); err != nil {
		return err
	}
	for _, p := range cfg.Routes {
		if err := runIP(ctx, "route", "add", p.String(), "dev", c.name, "src", cfg.VIP.String()); err != nil {
			return err
		}
		c.routes = append(c.routes, p.String())
	}
	return nil
}

func (c *capture) Name() string { return c.name }

// ClearAccessGrantRoutes removes only the access-grant /32s owned by this capture. Base
// overlay prefixes and the VIP address are untouched.
func (c *capture) ClearAccessGrantRoutes() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, route := range c.accessGrantRoutes {
		_, _ = exec.CommandContext(ctx, "ip", "route", "del", route, "dev", c.name).CombinedOutput()
	}
	c.accessGrantRoutes = nil
}

// AddAccessGrantRoute installs one exact real access-grant /32 through the capture TUN.
// The gateway remains the destination admission and ACL enforcement point.
func (c *capture) AddAccessGrantRoute(addr netip.Addr) error {
	route := addr.String() + "/32"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runIP(ctx, "route", "add", route, "dev", c.name, "src", c.vip.String()); err != nil {
		return err
	}
	c.accessGrantRoutes = append(c.accessGrantRoutes, route)
	return nil
}

func (c *capture) AccessGrantRoutes() []string {
	return append([]string(nil), c.accessGrantRoutes...)
}

func (c *capture) Read(p []byte) (int, error)  { return c.file.Read(p) }
func (c *capture) Write(p []byte) (int, error) { return c.file.Write(p) }

func (c *capture) Close() error {
	var err error
	c.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, route := range c.routes {
			_, _ = exec.CommandContext(ctx, "ip", "route", "del", route, "dev", c.name).CombinedOutput()
		}
		for _, route := range c.accessGrantRoutes {
			_, _ = exec.CommandContext(ctx, "ip", "route", "del", route, "dev", c.name).CombinedOutput()
		}
		_, _ = exec.CommandContext(ctx, "ip", "addr", "del", c.addr, "dev", c.name).CombinedOutput()
		err = c.file.Close()
		_, _ = exec.CommandContext(ctx, "ip", "link", "del", "dev", c.name).CombinedOutput()
	})
	return err
}

// cleanupOwned removes resources recorded in the journal. It only deletes an
// interface that still looks like a TUN device, and routes only when they are
// attached to that exact interface.
func cleanupOwned(iface, vip string, routes, accessGrantRoutes []string) error {
	if !validIfaceName(iface) {
		return fmt.Errorf("net-helper: refusing to clean invalid interface %q", iface)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := os.Stat(filepath.Join("/sys/class/net", iface, "tun_flags")); err != nil {
		// The interface is gone; routes should be gone with it.
		return nil
	}
	// Verify this is our capture before touching it. A conflicting TUN created
	// by another process must never be removed based only on its name.
	out, err := exec.CommandContext(ctx, "ip", "-o", "-4", "addr", "show", "dev", iface).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "inet "+vip+"/32") {
		return nil
	}
	for _, route := range routes {
		_, _ = exec.CommandContext(ctx, "ip", "route", "del", route, "dev", iface).CombinedOutput()
	}
	for _, route := range accessGrantRoutes {
		_, _ = exec.CommandContext(ctx, "ip", "route", "del", route, "dev", iface).CombinedOutput()
	}
	_, _ = exec.CommandContext(ctx, "ip", "link", "del", "dev", iface).CombinedOutput()
	return nil
}

func runIP(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("net-helper: ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// peerUID returns the effective Unix UID of the local peer.
func peerUID(conn net.Conn) (uint32, bool) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var uid uint32
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		uid = cred.Uid
	}); err != nil {
		return 0, false
	}
	return uid, credErr == nil
}

// fileOwnerUID returns the owning UID of a token file.
func FileOwnerUID(path string) (uint32, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
