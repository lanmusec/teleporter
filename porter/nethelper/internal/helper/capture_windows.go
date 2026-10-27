//go:build windows

package helper

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

type capture struct {
	dev               wgtun.Device
	info              interfaceInfo
	name              string
	vip               netip.Addr
	routes            []string
	accessGrantRoutes []string
	once              sync.Once
	read              []byte
}

func RequirePrivileges() error {
	token := windows.GetCurrentProcessToken()
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err == nil {
		if member, memberErr := token.IsMember(adminSID); memberErr == nil && member {
			return requireWintunDLL()
		}
	}
	if user, userErr := token.GetTokenUser(); userErr == nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return requireWintunDLL()
	}
	return errors.New("net-helper: must run elevated or as LocalSystem")
}

func requireWintunDLL() error {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	dll := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if _, err := os.Stat(dll); err != nil {
		return fmt.Errorf("net-helper: wintun.dll not found next to %s", exe)
	}
	return nil
}

func createCapture(cfg *captureConfig) (*capture, error) {
	if err := RequirePrivileges(); err != nil {
		return nil, err
	}
	if err := ensureCaptureSlotFree(cfg); err != nil {
		return nil, err
	}
	dev, err := wgtun.CreateTUN(cfg.TunName, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("net-helper: create Wintun adapter %s: %w", cfg.TunName, err)
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("net-helper: read Wintun adapter name: %w", err)
	}
	info, err := interfaceForDevice(dev, name)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	c := &capture{
		dev: dev, info: info, name: name, vip: cfg.VIP,
		read: make([]byte, 65535),
	}
	go func() {
		for range dev.Events() {
			// Packet I/O does not need interface events.
		}
	}()
	if err := c.setup(cfg); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// ensureCaptureSlotFree rejects a same-named adapter (Wintun would reuse it),
// an already-assigned VIP, and base prefixes that overlap an existing route.
func ensureCaptureSlotFree(cfg *captureConfig) error {
	if _, err := interfaceByAlias(cfg.TunName); err == nil {
		return fmt.Errorf("net-helper: interface %s already exists", cfg.TunName)
	} else if !isNotFound(err) {
		return fmt.Errorf("net-helper: inspect interface %s: %w", cfg.TunName, err)
	}
	addrs, err := unicastAddresses()
	if err != nil {
		return fmt.Errorf("net-helper: inspect local addresses: %w", err)
	}
	for _, entry := range addrs {
		if entry.Addr == cfg.VIP {
			return fmt.Errorf("net-helper: virtual IP %s is already assigned", cfg.VIP)
		}
	}
	routes, err := ipRoutes()
	if err != nil {
		return fmt.Errorf("net-helper: inspect local routes: %w", err)
	}
	for _, want := range cfg.Routes {
		for _, have := range routes {
			if have.Prefix.Bits() == 0 {
				continue
			}
			if have.Prefix.Overlaps(want) {
				return fmt.Errorf("net-helper: route %s conflicts with existing route %s", want, have.Prefix)
			}
		}
	}
	return nil
}

func interfaceForDevice(dev wgtun.Device, name string) (interfaceInfo, error) {
	provider, ok := dev.(interface{ LUID() uint64 })
	if !ok {
		return interfaceInfo{}, errors.New("net-helper: Wintun device does not expose its LUID")
	}
	luid := provider.LUID()
	if luid == 0 {
		return interfaceInfo{}, errors.New("net-helper: Wintun device returned an empty LUID")
	}
	// The adapter can appear in the IP Helper tables slightly after the Wintun
	// session starts.
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for {
		info, err := interfaceByLUID(luid)
		if err == nil {
			info.Alias = name
			return info, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if info, err := interfaceByAlias(name); err == nil {
		info.Alias = name
		return info, nil
	}
	return interfaceInfo{}, fmt.Errorf("net-helper: inspect Wintun interface (luid %#x): %w", luid, lastErr)
}

func (c *capture) setup(cfg *captureConfig) error {
	if err := setInterfaceMTU(c.info.LUID, cfg.MTU); err != nil {
		return fmt.Errorf("net-helper: set interface MTU: %w", err)
	}
	if err := addUnicastAddress(c.info.LUID, cfg.VIP); err != nil {
		return fmt.Errorf("net-helper: add virtual IP %s: %w", cfg.VIP, err)
	}
	for _, prefix := range cfg.Routes {
		if err := addForwardRoute(c.info.LUID, c.info.Index, prefix, 0); err != nil {
			return fmt.Errorf("net-helper: add route %s via %s: %w", prefix, c.name, err)
		}
		c.routes = append(c.routes, prefix.String())
	}
	return nil
}

func (c *capture) Name() string { return c.name }

func (c *capture) ClearAccessGrantRoutes() {
	if c.info.LUID != 0 {
		for _, raw := range c.accessGrantRoutes {
			if prefix, err := netip.ParsePrefix(raw); err == nil {
				_ = deleteForwardRoute(c.info.LUID, prefix)
			}
		}
	}
	c.accessGrantRoutes = nil
}

func (c *capture) AddAccessGrantRoute(addr netip.Addr) error {
	prefix := netip.PrefixFrom(addr, 32)
	if err := addForwardRoute(c.info.LUID, c.info.Index, prefix, 0); err != nil {
		return fmt.Errorf("net-helper: add access-grant route %s via %s: %w", prefix, c.name, err)
	}
	c.accessGrantRoutes = append(c.accessGrantRoutes, prefix.String())
	return nil
}

func (c *capture) AccessGrantRoutes() []string {
	return append([]string(nil), c.accessGrantRoutes...)
}

func (c *capture) Read(p []byte) (int, error) {
	bufs := [][]byte{c.read}
	sizes := []int{0}
	n, err := c.dev.Read(bufs, sizes, 0)
	if err != nil {
		return 0, err
	}
	if n != 1 || sizes[0] <= 0 {
		return 0, io.EOF
	}
	if sizes[0] > len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, c.read[:sizes[0]]), nil
}

func (c *capture) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.dev.Write([][]byte{p}, 0)
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, fmt.Errorf("net-helper: Wintun wrote %d packets", n)
	}
	return len(p), nil
}

func (c *capture) Close() error {
	var err error
	c.once.Do(func() {
		if c.info.LUID != 0 {
			for _, raw := range c.routes {
				if prefix, parseErr := netip.ParsePrefix(raw); parseErr == nil {
					_ = deleteForwardRoute(c.info.LUID, prefix)
				}
			}
			for _, raw := range c.accessGrantRoutes {
				if prefix, parseErr := netip.ParsePrefix(raw); parseErr == nil {
					_ = deleteForwardRoute(c.info.LUID, prefix)
				}
			}
			_ = deleteUnicastAddress(c.info.LUID, c.vip)
		}
		if c.dev != nil {
			err = c.dev.Close()
		}
	})
	return err
}

func cleanupOwned(iface, vip string, routes, accessGrantRoutes []string) error {
	if !validIfaceName(iface) {
		return fmt.Errorf("net-helper: refusing to clean invalid interface %q", iface)
	}
	info, err := interfaceByAlias(iface)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("net-helper: inspect interface %s: %w", iface, err)
	}
	vipAddr, err := netip.ParseAddr(vip)
	if err != nil || !vipAddr.Is4() {
		return fmt.Errorf("net-helper: invalid journal virtual IP %q", vip)
	}
	addrs, err := unicastAddresses()
	if err != nil {
		return fmt.Errorf("net-helper: inspect local addresses: %w", err)
	}
	owned := false
	for _, entry := range addrs {
		if entry.LUID == info.LUID && entry.Addr == vipAddr.Unmap() {
			owned = true
			break
		}
	}
	if !owned {
		return nil
	}
	var firstErr error
	record := func(err error) {
		if err != nil && !isNotFound(err) && firstErr == nil {
			firstErr = err
		}
	}
	for _, raw := range routes {
		if prefix, parseErr := netip.ParsePrefix(raw); parseErr == nil {
			record(deleteForwardRoute(info.LUID, prefix))
		}
	}
	for _, raw := range accessGrantRoutes {
		if prefix, parseErr := netip.ParsePrefix(raw); parseErr == nil {
			record(deleteForwardRoute(info.LUID, prefix))
		}
	}
	record(deleteUnicastAddress(info.LUID, vipAddr.Unmap()))
	// Closing the last handle removes the adapter. If another process still
	// holds it, Close only decrements the reference count.
	if adapter, openErr := wintun.OpenAdapter(iface); openErr == nil {
		_ = adapter.Close()
	}
	return firstErr
}

func peerUID(net.Conn) (uint32, bool) { return 0, false }

func FileOwnerUID(string) (uint32, bool) { return 0, false }
