package overlay

import (
	"errors"
	"net/netip"
	"testing"
)

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func mustAddr(s string) netip.Addr     { return netip.MustParseAddr(s) }

func TestNewPoolsValidation(t *testing.T) {
	valid, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/16"),
		mustPrefix("10.241.0.0/16"),
		[]netip.Prefix{mustPrefix("10.240.255.0/24"), mustPrefix("10.240.255.0/24")},
	)
	if err != nil {
		t.Fatalf("valid pools: %v", err)
	}
	if valid.Overlay() != mustPrefix("10.240.0.0/12") ||
		valid.Clients() != mustPrefix("10.240.0.0/16") ||
		valid.Networks() != mustPrefix("10.241.0.0/16") {
		t.Fatalf("unexpected pools: %+v", valid)
	}

	tests := []struct {
		name     string
		overlay  string
		clients  string
		networks string
		reserved []string
	}{
		{"client outside overlay", "10.240.0.0/12", "192.168.0.0/16", "10.241.0.0/16", nil},
		{"network outside overlay", "10.240.0.0/12", "10.240.0.0/16", "192.168.0.0/16", nil},
		{"clients overlap networks", "10.240.0.0/12", "10.240.0.0/16", "10.240.128.0/17", nil},
		{"ipv6 client pool", "10.240.0.0/12", "fd00::/64", "10.241.0.0/16", nil},
		{"overlay too broad", "0.0.0.0/7", "10.240.0.0/16", "10.241.0.0/16", nil},
		{"client pool too small", "10.240.0.0/12", "10.240.0.0/31", "10.241.0.0/16", nil},
		{"reserved outside overlay", "10.240.0.0/12", "10.240.0.0/16", "10.241.0.0/16", []string{"192.168.0.0/24"}},
		{"reserved too broad", "10.240.0.0/12", "10.240.0.0/16", "10.241.0.0/16", []string{"0.0.0.0/0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reserved := make([]netip.Prefix, 0, len(tt.reserved))
			for _, r := range tt.reserved {
				reserved = append(reserved, mustPrefix(r))
			}
			if _, err := NewPools(mustPrefix(tt.overlay), mustPrefix(tt.clients), mustPrefix(tt.networks), reserved); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func newTestPools(t *testing.T) *Pools {
	t.Helper()
	pools, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/28"),
		mustPrefix("10.241.0.0/24"),
		[]netip.Prefix{mustPrefix("10.240.0.2/32")},
	)
	if err != nil {
		t.Fatalf("new pools: %v", err)
	}
	return pools
}

func TestAllocateClient(t *testing.T) {
	pools := newTestPools(t)
	var got []netip.Addr
	for i := 0; i < 13; i++ { // .1-.14 minus reserved .2
		addr, err := pools.AllocateClient()
		if err != nil {
			t.Fatalf("allocate %d: %v", i, err)
		}
		got = append(got, addr)
	}
	for _, addr := range got {
		if addr == mustAddr("10.240.0.0") || addr == mustAddr("10.240.0.2") || addr == mustAddr("10.240.0.15") {
			t.Fatalf("allocated unusable address %s", addr)
		}
	}
	if _, err := pools.AllocateClient(); !errors.Is(err, ErrExhausted) {
		t.Fatalf("expected exhausted, got %v", err)
	}

	if err := pools.ReleaseClient(mustAddr("10.240.0.1")); err != nil {
		t.Fatalf("release: %v", err)
	}
	addr, err := pools.AllocateClient()
	if err != nil || addr != mustAddr("10.240.0.1") {
		t.Fatalf("reallocate = %s, %v; want 10.240.0.1", addr, err)
	}
}

func TestReserveClient(t *testing.T) {
	pools := newTestPools(t)
	if err := pools.ReserveClient(mustAddr("10.240.0.5")); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if !pools.ClientUsed(mustAddr("10.240.0.5")) {
		t.Fatal("client should be marked used")
	}
	if err := pools.ReserveClient(mustAddr("10.240.0.5")); err == nil {
		t.Fatal("expected duplicate reserve error")
	}
	for _, addr := range []string{"10.240.0.0", "10.240.0.15", "10.240.0.2", "10.240.1.1", "2001:db8::1"} {
		if err := pools.ReserveClient(mustAddr(addr)); err == nil {
			t.Fatalf("reserve %s unexpectedly succeeded", addr)
		}
	}
}

func TestAllocateClientSmallPool(t *testing.T) {
	pools, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/30"),
		mustPrefix("10.241.0.0/24"),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.240.0.1", "10.240.0.2"} {
		addr, err := pools.AllocateClient()
		if err != nil || addr != mustAddr(want) {
			t.Fatalf("allocate = %s, %v; want %s", addr, err, want)
		}
	}
	if _, err := pools.AllocateClient(); !errors.Is(err, ErrExhausted) {
		t.Fatalf("expected exhausted, got %v", err)
	}
}

func TestAllocateNetworkSegment(t *testing.T) {
	pools, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/16"),
		mustPrefix("10.241.0.0/24"),
		[]netip.Prefix{mustPrefix("10.241.0.64/26")},
	)
	if err != nil {
		t.Fatal(err)
	}

	first, err := pools.AllocateNetworkSegment(26)
	if err != nil || first != mustPrefix("10.241.0.0/26") {
		t.Fatalf("first = %s, %v", first, err)
	}
	second, err := pools.AllocateNetworkSegment(26)
	if err != nil || second != mustPrefix("10.241.0.128/26") {
		t.Fatalf("second = %s, %v", second, err)
	}
	third, err := pools.AllocateNetworkSegment(26)
	if err != nil || third != mustPrefix("10.241.0.192/26") {
		t.Fatalf("third = %s, %v", third, err)
	}
	if _, err := pools.AllocateNetworkSegment(26); !errors.Is(err, ErrExhausted) {
		t.Fatalf("expected exhausted, got %v", err)
	}
	if err := pools.ReleaseNetworkSegment(second); err != nil {
		t.Fatalf("release segment: %v", err)
	}
	again, err := pools.AllocateNetworkSegment(26)
	if err != nil || again != second {
		t.Fatalf("reallocate = %s, %v; want %s", again, err, second)
	}
	for _, bits := range []int{23, 31, 32} {
		if _, err := pools.AllocateNetworkSegment(bits); err == nil {
			t.Fatalf("bits %d unexpectedly accepted", bits)
		}
	}

	whole, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/16"),
		mustPrefix("10.241.0.0/24"),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := whole.AllocateNetworkSegment(24); err != nil || got != mustPrefix("10.241.0.0/24") {
		t.Fatalf("whole segment = %s, %v", got, err)
	}
	if _, err := whole.AllocateNetworkSegment(24); !errors.Is(err, ErrExhausted) {
		t.Fatalf("expected exhausted whole segment, got %v", err)
	}
}

func TestReserveNetworkSegment(t *testing.T) {
	pools, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/28"),
		mustPrefix("10.241.0.0/16"),
		[]netip.Prefix{mustPrefix("10.240.0.2/32")},
	)
	if err != nil {
		t.Fatalf("new pools: %v", err)
	}
	restored := mustPrefix("10.241.0.0/24")
	if err := pools.ReserveNetworkSegment(restored); err != nil {
		t.Fatalf("ReserveNetworkSegment: %v", err)
	}
	if err := pools.ReserveNetworkSegment(restored); err == nil {
		t.Fatal("duplicate reserved segment accepted")
	}
	if err := pools.ReserveNetworkSegment(mustPrefix("10.242.0.0/24")); err == nil {
		t.Fatal("segment outside the network pool accepted")
	}
	next, err := pools.AllocateNetworkSegment(24)
	if err != nil {
		t.Fatalf("AllocateNetworkSegment: %v", err)
	}
	if next == restored || next.Overlaps(restored) {
		t.Fatalf("allocated restored segment %s", next)
	}
	if got := pools.Segments(); len(got) != 2 {
		t.Fatalf("segments = %v, want 2", got)
	}
}

func TestAllocateNetworkSegmentsFromLargePool(t *testing.T) {
	pools, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/16"),
		mustPrefix("10.241.0.0/16"),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"10.241.0.0/24", "10.241.1.0/24", "10.241.2.0/24"} {
		got, err := pools.AllocateNetworkSegment(24)
		if err != nil || got != mustPrefix(want) {
			t.Fatalf("segment %d = %s, %v; want %s", i, got, err, want)
		}
	}
}

func TestAllocateMappedPrefix(t *testing.T) {
	pools, err := NewPools(
		mustPrefix("10.240.0.0/12"),
		mustPrefix("10.240.0.0/16"),
		mustPrefix("10.241.0.0/16"),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	real := mustPrefix("192.168.31.0/24")
	first, err := pools.AllocateMappedPrefix(real)
	if err != nil || first != mustPrefix("10.241.0.0/24") {
		t.Fatalf("first mapped prefix = %s, %v; want 10.241.0.0/24", first, err)
	}
	second, err := pools.AllocateMappedPrefix(real)
	if err != nil || second != mustPrefix("10.241.1.0/24") {
		t.Fatalf("second mapped prefix = %s, %v; want 10.241.1.0/24", second, err)
	}
	virtual, err := MapAddr(mustAddr("192.168.31.80"), real, second)
	if err != nil || virtual != mustAddr("10.241.1.80") {
		t.Fatalf("mapped address = %s, %v; want 10.241.1.80", virtual, err)
	}
	if err := pools.ReleaseNetworkSegment(second); err != nil {
		t.Fatalf("release mapped prefix: %v", err)
	}
	again, err := pools.AllocateMappedPrefix(real)
	if err != nil || again != second {
		t.Fatalf("reallocated mapped prefix = %s, %v; want %s", again, err, second)
	}
}

func TestMapPrefix(t *testing.T) {
	tests := []struct {
		real    string
		virtual string
		want    string
	}{
		{"192.168.31.0/24", "10.241.2.0/24", "10.241.2.0/24"},
		{"10.10.0.0/16", "10.241.0.0/16", "10.241.0.0/16"},
		{"192.168.31.128/25", "10.241.2.128/25", "10.241.2.128/25"},
		{"192.168.31.64/26", "10.241.2.192/26", "10.241.2.192/26"},
	}
	for _, tt := range tests {
		got, err := MapPrefix(mustPrefix(tt.real), mustPrefix(tt.virtual))
		if err != nil || got != mustPrefix(tt.want) {
			t.Fatalf("MapPrefix(%s, %s) = %s, %v; want %s", tt.real, tt.virtual, got, err, tt.want)
		}
	}

	for _, tt := range []struct {
		real    string
		virtual string
	}{
		{"192.168.31.0/24", "10.241.2.0/25"}, // must be same mask
		{"0.0.0.0/0", "10.241.2.0/24"},       // default route
		{"fd00::/64", "10.241.2.0/24"},       // IPv6
	} {
		if _, err := MapPrefix(mustPrefix(tt.real), mustPrefix(tt.virtual)); err == nil {
			t.Fatalf("MapPrefix(%s, %s) unexpectedly succeeded", tt.real, tt.virtual)
		}
	}
}

func TestMapAddrAndUnmap(t *testing.T) {
	realPrefix := mustPrefix("192.168.31.0/24")
	virtualPrefix := mustPrefix("10.241.2.0/24")
	real := mustAddr("192.168.31.80")
	virtual, err := MapAddr(real, realPrefix, virtualPrefix)
	if err != nil || virtual != mustAddr("10.241.2.80") {
		t.Fatalf("MapAddr = %s, %v; want 10.241.2.80", virtual, err)
	}
	back, err := UnmapAddr(virtual, virtualPrefix, realPrefix)
	if err != nil || back != real {
		t.Fatalf("UnmapAddr = %s, %v; want %s", back, err, real)
	}

	if _, err := MapAddr(mustAddr("192.168.32.1"), realPrefix, virtualPrefix); err == nil {
		t.Fatal("expected address outside real prefix error")
	}
	if _, err := MapAddr(real, realPrefix, mustPrefix("10.241.2.0/25")); err == nil {
		t.Fatal("expected mask mismatch error")
	}
	if _, err := UnmapAddr(mustAddr("10.241.3.1"), virtualPrefix, realPrefix); err == nil {
		t.Fatal("expected address outside virtual prefix error")
	}
}
