//go:build linux

package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// tunCapture is the headless Linux capture. The Electron app uses the
// privileged net-helper conduit instead; this path exists for Linux servers and
// isolated E2E environments.
type tunCapture struct {
	file   *os.File
	name   string
	addr   string
	routes []string
	once   sync.Once
}

func createCapture(name string, vip netip.Addr, prefixes []netip.Prefix, mtu int) (packetCapture, error) {
	if !vip.Is4() {
		return nil, fmt.Errorf("engine: capture virtual IP %s is not IPv4", vip)
	}
	if len(prefixes) == 0 {
		return nil, errors.New("engine: no overlay routes; refusing to create a TUN without routes")
	}
	if !validIfaceName(name) {
		return nil, fmt.Errorf("engine: invalid TUN name %q", name)
	}
	if out, err := exec.Command("ip", "link", "show", "dev", name).CombinedOutput(); err == nil {
		return nil, fmt.Errorf("engine: TUN %s already exists: %s", name, strings.TrimSpace(string(out)))
	}
	for _, p := range prefixes {
		if out, err := exec.Command("ip", "route", "show", p.String()).CombinedOutput(); err == nil && strings.TrimSpace(string(out)) != "" {
			return nil, fmt.Errorf("engine: route %s already exists: %s", p, strings.TrimSpace(string(out)))
		}
	}

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("engine: open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("engine: TUNSETIFF %s: %w", name, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	cap := &tunCapture{
		file: os.NewFile(uintptr(fd), "/dev/net/tun"),
		name: name,
		addr: vip.String() + "/32",
	}
	if err := cap.setup(vip, prefixes, mtu); err != nil {
		_ = cap.Close()
		return nil, err
	}
	return cap, nil
}

func (c *tunCapture) setup(vip netip.Addr, prefixes []netip.Prefix, mtu int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := runIP(ctx, "link", "set", "dev", c.name, "up", "mtu", fmt.Sprint(mtu)); err != nil {
		return err
	}
	// The overlay is IPv4-only; disabling IPv6 on the TUN avoids spurious
	// router-solicitation reads. The interface is removed on close.
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+c.name+"/disable_ipv6", []byte("1\n"), 0o644)
	if err := runIP(ctx, "addr", "replace", vip.String()+"/32", "dev", c.name); err != nil {
		return err
	}
	for _, p := range prefixes {
		if err := runIP(ctx, "route", "add", p.String(), "dev", c.name, "src", vip.String()); err != nil {
			return err
		}
		c.routes = append(c.routes, p.String())
	}
	return nil
}

func validIfaceName(name string) bool {
	if name == "" || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func runIP(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("engine: ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (c *tunCapture) Name() string { return c.name }

func (c *tunCapture) Read(p []byte) (int, error)  { return c.file.Read(p) }
func (c *tunCapture) Write(p []byte) (int, error) { return c.file.Write(p) }

func (c *tunCapture) Close() error {
	var err error
	c.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// Remove only resources this capture created. The TUN is closed after
		// the routes so the kernel does not keep stale routes behind.
		for _, route := range c.routes {
			_, _ = exec.CommandContext(ctx, "ip", "route", "del", route, "dev", c.name).CombinedOutput()
		}
		_, _ = exec.CommandContext(ctx, "ip", "addr", "del", c.addr, "dev", c.name).CombinedOutput()
		err = c.file.Close()
		_, _ = exec.CommandContext(ctx, "ip", "link", "del", "dev", c.name).CombinedOutput()
	})
	return err
}
