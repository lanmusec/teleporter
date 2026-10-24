// Package overlay implements pure address planning for the L3 overlay:
// pool validation, client virtual IP allocation, network virtual segment
// allocation, and stateless same-mask real <-> virtual prefix translation.
package overlay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

const (
	minPrefixBits  = 8
	maxSegmentBits = 30
)

// ErrExhausted is returned when no address or segment remains available.
var ErrExhausted = errors.New("overlay pool exhausted")

// Pools owns the overlay address plan. It only tracks in-memory usage;
// persistence and stable device bindings are the caller's responsibility.
type Pools struct {
	mu sync.Mutex

	overlay  netip.Prefix
	clients  netip.Prefix
	networks netip.Prefix
	reserved []netip.Prefix

	clientUsed map[netip.Addr]struct{}
	segments   []netip.Prefix
}

// NewPools validates the overlay/client/network pools and reserved prefixes.
// The client and network pools must be inside the overlay pool and must not
// overlap each other. Reserved prefixes may be inside either pool; matching
// client addresses and overlapping network segments are skipped.
func NewPools(overlay, clients, networks netip.Prefix, reserved []netip.Prefix) (*Pools, error) {
	overlay, err := normalizePool("overlay", overlay)
	if err != nil {
		return nil, err
	}
	clients, err = normalizePool("client", clients)
	if err != nil {
		return nil, err
	}
	networks, err = normalizePool("network", networks)
	if err != nil {
		return nil, err
	}
	if !prefixWithin(overlay, clients) {
		return nil, fmt.Errorf("client pool %s is outside overlay pool %s", clients, overlay)
	}
	if !prefixWithin(overlay, networks) {
		return nil, fmt.Errorf("network pool %s is outside overlay pool %s", networks, overlay)
	}
	if clients.Overlaps(networks) {
		return nil, fmt.Errorf("client pool %s overlaps network pool %s", clients, networks)
	}

	normalized := make([]netip.Prefix, 0, len(reserved))
	seen := make(map[netip.Prefix]struct{}, len(reserved))
	for _, p := range reserved {
		p, err = normalizeReserved(p)
		if err != nil {
			return nil, err
		}
		if !prefixWithin(overlay, p) {
			return nil, fmt.Errorf("reserved prefix %s is outside overlay pool %s", p, overlay)
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		normalized = append(normalized, p)
	}

	return &Pools{
		overlay:    overlay,
		clients:    clients,
		networks:   networks,
		reserved:   normalized,
		clientUsed: make(map[netip.Addr]struct{}),
	}, nil
}

func (p *Pools) Overlay() netip.Prefix  { return p.overlay }
func (p *Pools) Clients() netip.Prefix  { return p.clients }
func (p *Pools) Networks() netip.Prefix { return p.networks }

// AllocateClient returns the first free usable client virtual IP. The pool's
// network and broadcast addresses are never allocated.
func (p *Pools) AllocateClient() (netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.allocateClientLocked()
}

func (p *Pools) allocateClientLocked() (netip.Addr, error) {
	start, end := prefixRange(p.clients)
	for v := start + 1; v < end; v++ {
		addr := uint32ToAddr(uint32(v))
		if p.isReserved(addr) {
			continue
		}
		if _, used := p.clientUsed[addr]; used {
			continue
		}
		p.clientUsed[addr] = struct{}{}
		return addr, nil
	}
	return netip.Addr{}, ErrExhausted
}

// ReserveClient marks a specific client address as used. It is used when
// restoring persisted device bindings or assigning a requested address.
func (p *Pools) ReserveClient(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.Is4() {
		return fmt.Errorf("client address %s is not IPv4", addr)
	}
	if !p.clients.Contains(addr) {
		return fmt.Errorf("client address %s is outside client pool %s", addr, p.clients)
	}
	start, end := prefixRange(p.clients)
	v := uint64(addrUint32(addr))
	if v == start || v == end {
		return fmt.Errorf("client address %s is the pool network/broadcast address", addr)
	}
	if p.isReserved(addr) {
		return fmt.Errorf("client address %s is reserved", addr)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if _, used := p.clientUsed[addr]; used {
		return fmt.Errorf("client address %s is already allocated", addr)
	}
	p.clientUsed[addr] = struct{}{}
	return nil
}

// ReleaseClient releases a client address. Releasing an unused address is a
// no-op so journal/DB recovery can be idempotent.
func (p *Pools) ReleaseClient(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.Is4() || !p.clients.Contains(addr) {
		return fmt.Errorf("client address %s is outside client pool %s", addr, p.clients)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.clientUsed, addr)
	return nil
}

// ClientUsed reports whether an address is currently allocated.
func (p *Pools) ClientUsed(addr netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.clientUsed[addr.Unmap()]
	return ok
}

// AllocateNetworkSegment returns an unused, aligned prefix of the requested
// size from the network pool. For a real prefix, call with real.Bits() to
// allocate its same-mask virtual prefix; a larger prefix may also be allocated
// as an optional per-network container.
func (p *Pools) AllocateNetworkSegment(bits int) (netip.Prefix, error) {
	if bits < p.networks.Bits() || bits < minPrefixBits || bits > maxSegmentBits {
		return netip.Prefix{}, fmt.Errorf(
			"network segment /%d must be within [%d,%d]",
			bits, p.networks.Bits(), maxSegmentBits,
		)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	size := uint64(1) << (32 - bits)
	start, end := prefixRange(p.networks)
	if rem := start % size; rem != 0 {
		start += size - rem
	}
	for cur := start; cur+size-1 <= end; cur += size {
		candidate := netip.PrefixFrom(uint32ToAddr(uint32(cur)), bits).Masked()
		if !p.segmentAvailableLocked(candidate) {
			continue
		}
		p.segments = append(p.segments, candidate)
		return candidate, nil
	}
	return netip.Prefix{}, ErrExhausted
}

func (p *Pools) segmentAvailableLocked(prefix netip.Prefix) bool {
	if !prefixWithin(p.networks, prefix) {
		return false
	}
	for _, reserved := range p.reserved {
		if prefix.Overlaps(reserved) {
			return false
		}
	}
	for _, used := range p.segments {
		if prefix.Overlaps(used) {
			return false
		}
	}
	return true
}

// ReserveNetworkSegment marks an existing virtual segment as allocated during
// rehydration. The segment must be inside the network pool and must not overlap
// reserved prefixes or another allocated segment.
func (p *Pools) ReserveNetworkSegment(prefix netip.Prefix) error {
	prefix, err := normalizeSegment("network segment", prefix)
	if err != nil {
		return err
	}
	if !prefixWithin(p.networks, prefix) {
		return fmt.Errorf("network segment %s is outside network pool %s", prefix, p.networks)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.segmentAvailableLocked(prefix) {
		return fmt.Errorf("network segment %s overlaps a reserved or allocated prefix", prefix)
	}
	p.segments = append(p.segments, prefix)
	return nil
}

// ReleaseNetworkSegment releases a previously allocated segment. Releasing an
// unknown segment is a no-op.
func (p *Pools) ReleaseNetworkSegment(prefix netip.Prefix) error {
	prefix = prefix.Masked()
	if !prefixWithin(p.networks, prefix) {
		return fmt.Errorf("network segment %s is outside network pool %s", prefix, p.networks)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, used := range p.segments {
		if used == prefix {
			p.segments = append(p.segments[:i], p.segments[i+1:]...)
			return nil
		}
	}
	return nil
}

// Segments returns a copy of the currently allocated network segments.
func (p *Pools) Segments() []netip.Prefix {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]netip.Prefix(nil), p.segments...)
}

// AllocateMappedPrefix allocates a virtual prefix with the same mask as real
// from the network pool and returns the mapping. Each real prefix gets its own
// virtual prefix, so two networks may expose the same real subnet without
// colliding.
func (p *Pools) AllocateMappedPrefix(real netip.Prefix) (netip.Prefix, error) {
	real, err := normalizeReal("real", real)
	if err != nil {
		return netip.Prefix{}, err
	}
	virtual, err := p.AllocateNetworkSegment(real.Bits())
	if err != nil {
		return netip.Prefix{}, err
	}
	mapped, err := MapPrefix(real, virtual)
	if err != nil {
		_ = p.ReleaseNetworkSegment(virtual)
		return netip.Prefix{}, err
	}
	return mapped, nil
}

func (p *Pools) isReserved(addr netip.Addr) bool {
	for _, prefix := range p.reserved {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// MapPrefix maps a real prefix into an allocated virtual prefix with the same
// mask length. Host bits are preserved, so the mapping is reversible. The
// virtual prefix must have the same mask as the real prefix and must have been
// allocated from a network segment by the caller.
func MapPrefix(real, virtual netip.Prefix) (netip.Prefix, error) {
	real, err := normalizeReal("real", real)
	if err != nil {
		return netip.Prefix{}, err
	}
	virtual, err = normalizeSegment("virtual", virtual)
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

// MapAddr maps a single real address using its real prefix and the allocated
// virtual prefix. Both prefixes must have the same mask and the real address
// must be inside realPrefix.
func MapAddr(real netip.Addr, realPrefix, virtual netip.Prefix) (netip.Addr, error) {
	realPrefix, err := normalizeReal("real", realPrefix)
	if err != nil {
		return netip.Addr{}, err
	}
	virtual, err = normalizeSegment("virtual", virtual)
	if err != nil {
		return netip.Addr{}, err
	}
	if realPrefix.Bits() != virtual.Bits() {
		return netip.Addr{}, fmt.Errorf(
			"real prefix %s and virtual prefix %s must have the same mask", realPrefix, virtual,
		)
	}
	real = real.Unmap()
	if !real.Is4() || !realPrefix.Contains(real) {
		return netip.Addr{}, fmt.Errorf("address %s is outside real prefix %s", real, realPrefix)
	}
	mapped := mapAddrUnchecked(real, realPrefix.Bits(), virtual)
	return mapped, nil
}

// UnmapAddr maps a virtual address back to its real address. virtualPrefix is
// the result of MapPrefix(realPrefix, segment) and must have the same mask as
// realPrefix.
func UnmapAddr(virtual netip.Addr, virtualPrefix, realPrefix netip.Prefix) (netip.Addr, error) {
	virtualPrefix, err := normalizeReal("virtual", virtualPrefix)
	if err != nil {
		return netip.Addr{}, err
	}
	realPrefix, err = normalizeReal("real", realPrefix)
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
		return netip.Addr{}, fmt.Errorf("mapped address escapes real prefix %s", realPrefix)
	}
	return real, nil
}

func mapAddrUnchecked(addr netip.Addr, bits int, target netip.Prefix) netip.Addr {
	hostbits := uint(32 - bits)
	hostMask := (uint64(1) << hostbits) - 1
	v := uint64(addrUint32(target.Addr())) | (uint64(addrUint32(addr)) & hostMask)
	return uint32ToAddr(uint32(v))
}

func normalizePool(name string, p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s pool must be a valid IPv4 prefix", name)
	}
	if p.Bits() < minPrefixBits || p.Bits() > maxSegmentBits {
		return netip.Prefix{}, fmt.Errorf(
			"%s pool /%d must be within [%d,%d]", name, p.Bits(), minPrefixBits, maxSegmentBits,
		)
	}
	return p.Masked(), nil
}

func normalizeReal(name string, p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s prefix must be a valid IPv4 prefix", name)
	}
	if p.Bits() < minPrefixBits || p.Bits() > maxSegmentBits {
		return netip.Prefix{}, fmt.Errorf(
			"%s prefix /%d must be within [%d,%d]", name, p.Bits(), minPrefixBits, maxSegmentBits,
		)
	}
	return p.Masked(), nil
}

func normalizeSegment(name string, p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%s must be a valid IPv4 prefix", name)
	}
	if p.Bits() < minPrefixBits || p.Bits() > maxSegmentBits {
		return netip.Prefix{}, fmt.Errorf(
			"%s /%d must be within [%d,%d]", name, p.Bits(), minPrefixBits, maxSegmentBits,
		)
	}
	return p.Masked(), nil
}

func normalizeReserved(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || !p.Addr().Is4() {
		return netip.Prefix{}, errors.New("reserved prefix must be a valid IPv4 prefix")
	}
	if p.Bits() < minPrefixBits || p.Bits() > 32 {
		return netip.Prefix{}, fmt.Errorf(
			"reserved prefix /%d must be within [%d,32]", p.Bits(), minPrefixBits,
		)
	}
	return p.Masked(), nil
}

func prefixWithin(pool, prefix netip.Prefix) bool {
	poolStart, poolEnd := prefixRange(pool)
	start, end := prefixRange(prefix)
	return start >= poolStart && end <= poolEnd
}

func prefixRange(p netip.Prefix) (uint64, uint64) {
	p = p.Masked()
	start := uint64(addrUint32(p.Addr()))
	hostBits := uint(32 - p.Bits())
	end := start | ((uint64(1) << hostBits) - 1)
	return start, end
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
