package dnsproxy

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func testAllocator() (*Allocator, *time.Time) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := NewAllocator(netip.MustParsePrefix("198.18.0.0/16"))
	a.SetClock(func() time.Time { return now })
	return a, &now
}

func TestAllocateIsStableAndLeavesReservedAddresses(t *testing.T) {
	a, _ := testAllocator()
	ip := netip.MustParseAddr("10.10.1.5")
	fake1, err := a.AllocateIP(ip, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fake2, err := a.AllocateIP(ip, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if fake1 != fake2 {
		t.Fatalf("allocation not stable: %s != %s", fake1, fake2)
	}
	if fake1.String() != "198.18.0.3" {
		t.Fatalf("first fake = %s, want 198.18.0.3", fake1)
	}
	if fake1 == netip.MustParseAddr("198.18.0.1") || fake1 == netip.MustParseAddr("198.18.0.2") {
		t.Fatal("allocated a reserved address")
	}
	m, ok := a.Lookup(fake1)
	if !ok || m.Kind != KindIP || m.RealIP != ip {
		t.Fatalf("mapping = %+v, ok=%v", m, ok)
	}
}

func TestDomainAllocation(t *testing.T) {
	a, _ := testAllocator()
	fake, err := a.AllocateDomain("App.Corp.Local.", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := a.AllocateDomain("app.corp.local", time.Minute)
	if fake != again {
		t.Fatal("domain normalization should reuse the mapping")
	}
	m, ok := a.Lookup(fake)
	if !ok || m.Kind != KindDomain || m.Domain != "app.corp.local" {
		t.Fatalf("mapping = %+v", m)
	}
}

func TestExpiryAndPinnedEntries(t *testing.T) {
	a, now := testAllocator()
	ip := netip.MustParseAddr("10.10.1.5")
	fake, err := a.AllocateIP(ip, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Acquire(fake); !ok {
		t.Fatal("acquire failed")
	}
	*now = now.Add(11 * time.Second)
	if m, ok := a.Lookup(fake); !ok || m.RealIP != ip {
		t.Fatal("pinned mapping must survive expiry")
	}
	a.Release(fake)
	*now = now.Add(2 * time.Minute)
	if _, ok := a.Lookup(fake); ok {
		t.Fatal("expired mapping should be gone")
	}
}

func TestExpiredMappingIsReused(t *testing.T) {
	a, now := testAllocator()
	ip := netip.MustParseAddr("10.10.1.5")
	first, _ := a.AllocateIP(ip, time.Second)
	*now = now.Add(2 * time.Second)
	second, err := a.AllocateIP(netip.MustParseAddr("10.10.1.6"), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatal("expired fake address should be reusable")
	}
	if _, ok := a.Lookup(first); ok {
		t.Fatal("expired mapping should not resolve")
	}
}

func TestLRUEviction(t *testing.T) {
	a := NewAllocator(netip.MustParsePrefix("198.18.0.0/29"))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a.SetClock(func() time.Time { return now })
	var fakes []netip.Addr
	for i := 1; i <= 4; i++ {
		fake, err := a.AllocateIP(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), time.Minute)
		if err != nil {
			t.Fatalf("allocate %d: %v", i, err)
		}
		fakes = append(fakes, fake)
	}
	if _, ok := a.Lookup(fakes[0]); !ok {
		t.Fatal("lookup failed")
	}
	fifth, err := a.AllocateIP(netip.MustParseAddr("10.0.0.5"), time.Minute)
	if err != nil {
		t.Fatalf("evicting allocation: %v", err)
	}
	if m, ok := a.Lookup(fakes[1]); ok && m.RealIP.String() != "10.0.0.5" {
		t.Fatalf("least recently used mapping survived: %+v", m)
	}
	if _, ok := a.Lookup(fifth); !ok {
		t.Fatal("new mapping missing")
	}
}

func TestPoolExhaustionWithPinnedEntries(t *testing.T) {
	a := NewAllocator(netip.MustParsePrefix("198.18.0.0/29"))
	var fakes []netip.Addr
	for i := 1; i <= 4; i++ {
		fake, err := a.AllocateIP(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		a.Acquire(fake)
		fakes = append(fakes, fake)
	}
	if _, err := a.AllocateIP(netip.MustParseAddr("10.0.0.99"), time.Minute); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("error = %v, want ErrPoolExhausted", err)
	}
	for _, fake := range fakes {
		a.Release(fake)
	}
}

func TestInvalidateIPs(t *testing.T) {
	a, _ := testAllocator()
	in, _ := a.AllocateIP(netip.MustParseAddr("10.10.1.5"), time.Minute)
	out, _ := a.AllocateIP(netip.MustParseAddr("192.168.1.5"), time.Minute)
	domain, _ := a.AllocateDomain("corp.local", time.Minute)
	a.InvalidateIPs(func(ip netip.Addr) bool { return ip.IsPrivate() && ip.Is4() && ip.As4()[0] == 10 })
	if _, ok := a.Lookup(in); !ok {
		t.Fatal("in-egress mapping was removed")
	}
	if _, ok := a.Lookup(out); ok {
		t.Fatal("out-of-egress mapping was not removed")
	}
	if _, ok := a.Lookup(domain); !ok {
		t.Fatal("domain mapping should be preserved")
	}
	a.ClearDomains()
	if _, ok := a.Lookup(domain); ok {
		t.Fatal("domain mapping was not cleared")
	}
}

func TestAllocateRejectsInvalidTargets(t *testing.T) {
	a, _ := testAllocator()
	if _, err := a.AllocateIP(netip.MustParseAddr("2001:db8::1"), time.Minute); err == nil {
		t.Fatal("IPv6 target should be rejected")
	}
	if _, err := a.AllocateIP(netip.MustParseAddr("198.18.0.9"), time.Minute); err == nil {
		t.Fatal("fake-pool target should be rejected")
	}
}
