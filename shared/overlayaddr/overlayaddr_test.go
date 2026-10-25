package overlayaddr

import (
	"net/netip"
	"testing"
)

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func mustAddr(s string) netip.Addr     { return netip.MustParseAddr(s) }

func TestMapPrefix(t *testing.T) {
	tests := []struct {
		real, virtual, want string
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
	for _, tt := range []struct{ real, virtual string }{
		{"192.168.31.0/24", "10.241.2.0/25"},
		{"0.0.0.0/0", "10.241.2.0/24"},
		{"fd00::/64", "10.241.2.0/24"},
	} {
		if _, err := MapPrefix(mustPrefix(tt.real), mustPrefix(tt.virtual)); err == nil {
			t.Fatalf("MapPrefix(%s, %s) unexpectedly succeeded", tt.real, tt.virtual)
		}
	}
}

func TestMapAddrRoundTrip(t *testing.T) {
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

func TestMapAddrBoundaries(t *testing.T) {
	for _, bits := range []int{8, 16, 24, 28, 30} {
		real := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), bits).Masked()
		virtual := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), bits).Masked()
		for _, addr := range []netip.Addr{real.Addr(), lastAddr(real)} {
			mapped, err := MapAddr(addr, real, virtual)
			if err != nil {
				t.Fatalf("/%d MapAddr(%s): %v", bits, addr, err)
			}
			if !virtual.Contains(mapped) {
				t.Fatalf("/%d mapped %s outside %s", bits, mapped, virtual)
			}
			back, err := UnmapAddr(mapped, virtual, real)
			if err != nil || back != addr {
				t.Fatalf("/%d round trip %s -> %s -> %s, %v", bits, addr, mapped, back, err)
			}
		}
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	start := addrUint32(p.Masked().Addr())
	hostbits := uint(32 - p.Bits())
	return uint32ToAddr(start | uint32((uint64(1)<<hostbits)-1))
}
