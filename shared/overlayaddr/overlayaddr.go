// Package overlayaddr implements the stateless same-mask real <-> virtual
// address mapping used by the L3 overlay. Host bits are preserved, so a
// mapping is reversible and does not require per-flow state.
package overlayaddr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// MinPrefixBits is the narrowest supported real/virtual prefix (/8).
	MinPrefixBits = 8
	// MaxPrefixBits is the widest supported real/virtual prefix (/30).
	MaxPrefixBits = 30
)

func normalize(name string, p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s prefix must be a valid IPv4 prefix", name)
	}
	if p.Bits() < MinPrefixBits || p.Bits() > MaxPrefixBits {
		return netip.Prefix{}, fmt.Errorf(
			"%s /%d must be within [%d,%d]", name, p.Bits(), MinPrefixBits, MaxPrefixBits,
		)
	}
	return p.Masked(), nil
}

// NormalizeReal validates and masks a real prefix.
func NormalizeReal(name string, p netip.Prefix) (netip.Prefix, error) {
	return normalize(name, p)
}

// NormalizeVirtual validates and masks a virtual prefix. Virtual prefixes use
// the same /8-/30 bounds as real prefixes.
func NormalizeVirtual(name string, p netip.Prefix) (netip.Prefix, error) {
	return normalize(name, p)
}

// MapPrefix maps a real prefix onto the allocated virtual prefix with the same
// mask. The virtual prefix must already be the network segment allocated by
// the center for this real prefix.
func MapPrefix(real, virtual netip.Prefix) (netip.Prefix, error) {
	real, err := NormalizeReal("real", real)
	if err != nil {
		return netip.Prefix{}, err
	}
	virtual, err = NormalizeVirtual("virtual", virtual)
	if err != nil {
		return netip.Prefix{}, err
	}
	if real.Bits() != virtual.Bits() {
		return netip.Prefix{}, fmt.Errorf(
			"real prefix %s and virtual prefix %s must have the same mask", real, virtual,
		)
	}
	mappedAddr := mapAddrUnchecked(real.Addr(), real.Bits(), virtual)
	mapped := netip.PrefixFrom(mappedAddr, real.Bits()).Masked()
	if mapped != virtual {
		return netip.Prefix{}, fmt.Errorf(
			"real prefix %s does not map onto virtual prefix %s", real, virtual,
		)
	}
	return mapped, nil
}

// MapAddr maps one real address through a real/virtual prefix pair. The two
// prefixes must have the same mask and the address must be inside realPrefix.
func MapAddr(real netip.Addr, realPrefix, virtualPrefix netip.Prefix) (netip.Addr, error) {
	realPrefix, err := NormalizeReal("real", realPrefix)
	if err != nil {
		return netip.Addr{}, err
	}
	virtualPrefix, err = NormalizeVirtual("virtual", virtualPrefix)
	if err != nil {
		return netip.Addr{}, err
	}
	if realPrefix.Bits() != virtualPrefix.Bits() {
		return netip.Addr{}, fmt.Errorf(
			"real prefix %s and virtual prefix %s must have the same mask", realPrefix, virtualPrefix,
		)
	}
	real = real.Unmap()
	if !real.Is4() || !realPrefix.Contains(real) {
		return netip.Addr{}, fmt.Errorf("address %s is outside real prefix %s", real, realPrefix)
	}
	return mapAddrUnchecked(real, realPrefix.Bits(), virtualPrefix), nil
}

// UnmapAddr maps a virtual address back to its real address.
func UnmapAddr(virtual netip.Addr, virtualPrefix, realPrefix netip.Prefix) (netip.Addr, error) {
	virtualPrefix, err := NormalizeVirtual("virtual", virtualPrefix)
	if err != nil {
		return netip.Addr{}, err
	}
	realPrefix, err = NormalizeReal("real", realPrefix)
	if err != nil {
		return netip.Addr{}, err
	}
	if virtualPrefix.Bits() != realPrefix.Bits() {
		return netip.Addr{}, fmt.Errorf(
			"virtual %s and real %s must have the same mask", virtualPrefix, realPrefix,
		)
	}
	virtual = virtual.Unmap()
	if !virtual.Is4() || !virtualPrefix.Contains(virtual) {
		return netip.Addr{}, fmt.Errorf("address %s is outside virtual prefix %s", virtual, virtualPrefix)
	}
	real := mapAddrUnchecked(virtual, virtualPrefix.Bits(), realPrefix)
	if !realPrefix.Contains(real) {
		return netip.Addr{}, errors.New("mapped address escapes real prefix")
	}
	return real, nil
}

func mapAddrUnchecked(addr netip.Addr, bits int, target netip.Prefix) netip.Addr {
	hostBits := uint(32 - bits)
	hostMask := (uint64(1) << hostBits) - 1
	v := uint64(addrUint32(target.Addr())) | (uint64(addrUint32(addr)) & hostMask)
	return uint32ToAddr(uint32(v))
}

func addrUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
