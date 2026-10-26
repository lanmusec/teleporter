//go:build darwin

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

const (
	darwinIfconfig = "/sbin/ifconfig"
	darwinRoute    = "/sbin/route"
	// tunPacketOffset is the 4-byte address-family header used by utun.
	tunPacketOffset = 4
)

type capture struct {
	dev               wgtun.Device
	name              string
	addr              string
	routes            []string
	accessGrantRoutes []string
	once              sync.Once
	read              []byte
}

func RequirePrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("net-helper: must run as root to create a utun device")
	}
	return nil
}

func createCapture(cfg *captureConfig) (*capture, error) {
	if err := RequirePrivileges(); err != nil {
		return nil, err
	}
	dev, err := wgtun.CreateTUN("utun", cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("net-helper: create utun: %w", err)
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("net-helper: read utun name: %w", err)
	}
	c := &capture{dev: dev, name: name, addr: cfg.VIP.String(), read: make([]byte, tunPacketOffset+65535)}
	go func() {
		for range dev.Events() {
			// Drain libp2p-independent interface events; packet I/O does not need them.
		}
	}()
	if err := c.setup(cfg); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *capture) setup(cfg *captureConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// utun is point-to-point: use the virtual IP as both local and destination
	// address and add the overlay prefixes as explicit interface routes.
	if err := runCommand(ctx, darwinIfconfig, c.name, "inet", c.addr, c.addr,
		"netmask", "255.255.255.255", "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		return err
	}
	for _, prefix := range cfg.Routes {
		if err := runCommand(ctx, darwinRoute, "-n", "add", "-net", prefix.String(), "-interface", c.name); err != nil {
			return fmt.Errorf("net-helper: add route %s via %s: %w", prefix, c.name, err)
		}
		c.routes = append(c.routes, prefix.String())
	}
	return nil
}

func (c *capture) Name() string { return c.name }

func (c *capture) ClearAccessGrantRoutes() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, route := range c.accessGrantRoutes {
		_, _ = exec.CommandContext(ctx, darwinRoute, "-n", "delete", "-net", route, "-interface", c.name).CombinedOutput()
	}
	c.accessGrantRoutes = nil
}

func (c *capture) AddAccessGrantRoute(addr netip.Addr) error {
	route := addr.String() + "/32"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runCommand(ctx, darwinRoute, "-n", "add", "-net", route, "-interface", c.name); err != nil {
		return fmt.Errorf("net-helper: add access-grant route %s via %s: %w", route, c.name, err)
	}
	c.accessGrantRoutes = append(c.accessGrantRoutes, route)
	return nil
}

func (c *capture) AccessGrantRoutes() []string {
	return append([]string(nil), c.accessGrantRoutes...)
}

func (c *capture) Read(p []byte) (int, error) {
	bufs := [][]byte{c.read}
	sizes := []int{0}
	n, err := c.dev.Read(bufs, sizes, tunPacketOffset)
	if err != nil {
		return 0, err
	}
	if n != 1 || sizes[0] <= 0 {
		return 0, io.EOF
	}
	if sizes[0] > len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, c.read[tunPacketOffset:tunPacketOffset+sizes[0]]), nil
}

func (c *capture) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	buf := make([]byte, tunPacketOffset+len(p))
	copy(buf[tunPacketOffset:], p)
	n, err := c.dev.Write([][]byte{buf}, tunPacketOffset)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, fmt.Errorf("net-helper: utun wrote %d packets", n)
	}
	return len(p), nil
}

func (c *capture) Close() error {
	var err error
	c.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, route := range c.routes {
			_, _ = exec.CommandContext(ctx, darwinRoute, "-n", "delete", "-net", route, "-interface", c.name).CombinedOutput()
		}
		for _, route := range c.accessGrantRoutes {
			_, _ = exec.CommandContext(ctx, darwinRoute, "-n", "delete", "-net", route, "-interface", c.name).CombinedOutput()
		}
		err = c.dev.Close()
	})
	return err
}

// cleanupOwned removes routes left by a crashed helper. A utun interface is
// removed by the kernel when the owning fd closes, so only delete routes when
// the interface is still ours (address matches the journal VIP).
func cleanupOwned(iface, vip string, routes, accessGrantRoutes []string) error {
	if !validIfaceName(iface) || !strings.HasPrefix(iface, "utun") {
		return fmt.Errorf("net-helper: refusing to clean invalid utun name %q", iface)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, darwinIfconfig, iface).CombinedOutput()
	if err != nil {
		// Interface is gone; routes attached to it should be gone too.
		return nil
	}
	if !strings.Contains(string(out), "inet "+vip+" ") {
		return nil
	}
	for _, route := range routes {
		_, _ = exec.CommandContext(ctx, darwinRoute, "-n", "delete", "-net", route, "-interface", iface).CombinedOutput()
	}
	for _, route := range accessGrantRoutes {
		_, _ = exec.CommandContext(ctx, darwinRoute, "-n", "delete", "-net", route, "-interface", iface).CombinedOutput()
	}
	return nil
}

func runCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("net-helper: %s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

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

func peerUID(conn net.Conn) (uint32, bool) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var uid uint32
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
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
