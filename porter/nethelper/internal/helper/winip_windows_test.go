//go:build windows

package helper

import (
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestRawSockaddrInet6RoundTrip(t *testing.T) {
	var raw windows.RawSockaddrInet6
	addr := netip.MustParseAddr("10.1.2.3")
	setRawSockaddrInet6(&raw, addr)
	if raw.Family != windows.AF_INET {
		t.Fatalf("family = %d", raw.Family)
	}
	sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&raw))
	if sa.Addr != [4]byte{10, 1, 2, 3} {
		t.Fatalf("address bytes = %v", sa.Addr)
	}
	got, ok := rawSockaddrInet6Addr(&raw)
	if !ok || got != addr {
		t.Fatalf("round trip = %v, %v", got, ok)
	}
	raw.Family = windows.AF_INET6
	if _, ok := rawSockaddrInet6Addr(&raw); ok {
		t.Fatal("accepted a non-IPv4 sockaddr")
	}
}

func TestRawSockaddrInetAndPrefix(t *testing.T) {
	var raw windows.RawSockaddrInet
	addr := netip.MustParseAddr("192.0.2.10")
	setRawSockaddrInet(&raw, addr)
	if raw.Family != windows.AF_INET {
		t.Fatalf("family = %d", raw.Family)
	}
	sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&raw))
	if sa.Addr != [4]byte{192, 0, 2, 10} {
		t.Fatalf("address bytes = %v", sa.Addr)
	}
	got, ok := rawSockaddrInetAddr(&raw)
	if !ok || got != addr {
		t.Fatalf("round trip = %v, %v", got, ok)
	}
	prefix, ok := rawSockaddrInetPrefix(&raw, 32)
	if !ok || prefix != netip.PrefixFrom(addr, 32) {
		t.Fatalf("prefix = %v, %v", prefix, ok)
	}
	if _, ok := rawSockaddrInetPrefix(&raw, 33); ok {
		t.Fatal("accepted an invalid prefix length")
	}
}

func TestIsNotFound(t *testing.T) {
	if !isNotFound(windows.ERROR_FILE_NOT_FOUND) || !isNotFound(windows.ERROR_NOT_FOUND) {
		t.Fatal("not-found errors not recognized")
	}
	if isNotFound(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("access denied treated as not found")
	}
}
