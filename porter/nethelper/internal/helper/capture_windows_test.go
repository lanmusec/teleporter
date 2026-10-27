//go:build windows

package helper

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

type fakeTunDevice struct {
	packet      []byte
	written     []byte
	writeOffset int
}

func (f *fakeTunDevice) File() *os.File { return nil }

func (f *fakeTunDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if f.packet == nil {
		return 0, io.EOF
	}
	n := copy(bufs[0][offset:], f.packet)
	sizes[0] = n
	return 1, nil
}

func (f *fakeTunDevice) Write(bufs [][]byte, offset int) (int, error) {
	f.writeOffset = offset
	f.written = append([]byte(nil), bufs[0][offset:]...)
	return len(bufs), nil
}

func (f *fakeTunDevice) MTU() (int, error)          { return 1350, nil }
func (f *fakeTunDevice) Name() (string, error)      { return "tporter0", nil }
func (f *fakeTunDevice) Events() <-chan wgtun.Event { return nil }
func (f *fakeTunDevice) Close() error               { return nil }
func (f *fakeTunDevice) BatchSize() int             { return 1 }

func TestCaptureReadWriteUsesRawPackets(t *testing.T) {
	packet := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}
	dev := &fakeTunDevice{packet: packet}
	c := &capture{dev: dev, read: make([]byte, 65535)}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], packet) {
		t.Fatalf("read %x", buf[:n])
	}
	if n, err := c.Write(packet); err != nil || n != len(packet) {
		t.Fatalf("write = %d, %v", n, err)
	}
	if dev.writeOffset != 0 {
		t.Fatalf("write offset = %d, want 0", dev.writeOffset)
	}
	if !bytes.Equal(dev.written, packet) {
		t.Fatalf("written %x", dev.written)
	}
}

func TestCaptureReadRejectsShortBuffer(t *testing.T) {
	dev := &fakeTunDevice{packet: make([]byte, 100)}
	c := &capture{dev: dev, read: make([]byte, 65535)}
	if _, err := c.Read(make([]byte, 10)); err != io.ErrShortBuffer {
		t.Fatalf("err = %v", err)
	}
}

func TestCaptureWriteEmptyPacket(t *testing.T) {
	dev := &fakeTunDevice{}
	c := &capture{dev: dev, read: make([]byte, 65535)}
	if n, err := c.Write(nil); err != nil || n != 0 {
		t.Fatalf("write = %d, %v", n, err)
	}
}

// TestPrivilegedWintunLifecycle creates a real Wintun adapter and temporary
// address/route. It is skipped unless TPORTER_PRIVILEGED_TEST=1 and an elevated
// shell supplies TPORTER_WINTUN_DLL.
func TestPrivilegedWintunLifecycle(t *testing.T) {
	if os.Getenv("TPORTER_PRIVILEGED_TEST") != "1" {
		t.Skip("set TPORTER_PRIVILEGED_TEST=1 in an elevated shell to run")
	}
	dll := os.Getenv("TPORTER_WINTUN_DLL")
	if dll == "" {
		t.Skip("set TPORTER_WINTUN_DLL to the verified wintun.dll")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	targetDLL := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if raw, err := os.ReadFile(dll); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(targetDLL, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RequirePrivileges(); err != nil {
		t.Fatal(err)
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	iface := "tpt" + hex.EncodeToString(suffix[:])
	vip := netip.MustParseAddr("198.51.99.9")
	prefix := netip.MustParsePrefix("198.51.100.0/24")
	cfg := &captureConfig{VIP: vip, Routes: []netip.Prefix{prefix}, TunName: iface, MTU: 1350}
	if err := ensureCaptureSlotFree(cfg); err != nil {
		t.Fatal(err)
	}
	dev, err := wgtun.CreateTUN(iface, cfg.MTU)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = dev.Close()
			_ = cleanupOwned(iface, vip.String(), []string{prefix.String()}, nil)
		}
	})
	info, err := interfaceForDevice(dev, iface)
	if err != nil {
		t.Fatal(err)
	}
	if err := setInterfaceMTU(info.LUID, cfg.MTU); err != nil {
		t.Fatal(err)
	}
	if err := addUnicastAddress(info.LUID, vip); err != nil {
		t.Fatal(err)
	}
	if err := addForwardRoute(info.LUID, info.Index, prefix, 0); err != nil {
		t.Fatal(err)
	}
	if !addressPresent(info.LUID, vip) {
		t.Fatal("virtual IP was not added")
	}
	if !routePresent(info.LUID, prefix) {
		t.Fatal("overlay route was not added")
	}
	current, err := interfaceByLUID(info.LUID)
	if err != nil || int(current.MTU) != cfg.MTU {
		t.Fatalf("MTU = %d, %v", current.MTU, err)
	}
	checker, err := newLocalConflictChecker(iface)
	if err != nil {
		t.Fatal(err)
	}
	if conflict, err := checker(netip.MustParseAddr("198.51.100.10")); err != nil || conflict {
		t.Fatalf("own route reported as conflict: %v, %v", conflict, err)
	}
	if err := cleanupOwned(iface, vip.String(), []string{prefix.String()}, nil); err != nil {
		t.Fatal(err)
	}
	if addressPresent(info.LUID, vip) || routePresent(info.LUID, prefix) {
		t.Fatal("cleanup did not remove the address/route")
	}
	closed = true
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := interfaceByAlias(iface); !isNotFound(err) {
		t.Fatalf("adapter still present: %v", err)
	}
	if err := cleanupOwned(iface, vip.String(), []string{prefix.String()}, nil); err != nil {
		t.Fatalf("idempotent cleanup: %v", err)
	}
}

func addressPresent(luid uint64, addr netip.Addr) bool {
	entries, err := unicastAddresses()
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.LUID == luid && entry.Addr == addr {
			return true
		}
	}
	return false
}

func routePresent(luid uint64, prefix netip.Prefix) bool {
	entries, err := ipRoutes()
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.LUID == luid && entry.Prefix == prefix {
			return true
		}
	}
	return false
}
