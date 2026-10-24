package dnsproxy

import (
	"container/list"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var ErrPoolExhausted = errors.New("fake-IP 地址池已耗尽")

type Kind uint8

const (
	KindIP Kind = iota + 1
	KindDomain
)

type Mapping struct {
	Fake    netip.Addr
	Kind    Kind
	RealIP  netip.Addr
	Domain  string
	Expires time.Time
}

type entry struct {
	mapping Mapping
	element *list.Element
	refs    int
}

// Allocator hands out stable fake addresses for real IPs and fallback domains.
// Entries are LRU evictable unless an active connection holds a reference.
type Allocator struct {
	mu       sync.Mutex
	pool     netip.Prefix
	first    uint32
	last     uint32
	cursor   uint32
	capacity uint32
	entries  map[netip.Addr]*entry
	byKey    map[string]*entry
	lru      *list.List
	now      func() time.Time
}

func NewAllocator(pool netip.Prefix) *Allocator {
	pool = pool.Masked()
	if !pool.IsValid() || !pool.Addr().Is4() || pool.Bits() < 16 || pool.Bits() > 29 {
		panic("fake-IP pool must be an IPv4 prefix between /16 and /29")
	}
	first := ipToUint32(pool.Addr())
	last := first | (^uint32(0) >> pool.Bits())
	start := first + 3 // network, TUN and DNS addresses are reserved
	end := last - 1    // broadcast
	if end < start {
		panic("fake-IP pool is too small")
	}
	return &Allocator{
		pool:     pool,
		first:    first,
		last:     last,
		cursor:   start,
		capacity: end - start + 1,
		entries:  make(map[netip.Addr]*entry),
		byKey:    make(map[string]*entry),
		lru:      list.New(),
		now:      time.Now,
	}
}

func (a *Allocator) SetClock(now func() time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.now = now
}

func (a *Allocator) AllocateIP(real netip.Addr, ttl time.Duration) (netip.Addr, error) {
	if !real.Is4() {
		return netip.Addr{}, errors.New("fake-IP 仅支持 IPv4 目标")
	}
	if a.pool.Contains(real) {
		return netip.Addr{}, errors.New("目标地址位于 fake-IP 地址池")
	}
	key := "i:" + real.String()
	return a.allocate(key, Mapping{Kind: KindIP, RealIP: real}, ttl)
}

func (a *Allocator) AllocateDomain(domain string, ttl time.Duration) (netip.Addr, error) {
	domain = normalizeDomain(domain)
	if domain == "" {
		return netip.Addr{}, errors.New("域名不能为空")
	}
	key := "d:" + domain
	return a.allocate(key, Mapping{Kind: KindDomain, Domain: domain}, ttl)
}

func (a *Allocator) allocate(key string, mapping Mapping, ttl time.Duration) (netip.Addr, error) {
	if ttl <= 0 {
		return netip.Addr{}, errors.New("fake-IP TTL 必须大于 0")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if existing, ok := a.byKey[key]; ok {
		if now.Before(existing.mapping.Expires) || existing.refs > 0 {
			existing.mapping.Expires = now.Add(ttl)
			a.touch(existing)
			return existing.mapping.Fake, nil
		}
		a.remove(existing)
	}
	a.expireLocked(now)
	if uint32(len(a.entries)) >= a.capacity {
		a.evictLocked()
	}
	if uint32(len(a.entries)) >= a.capacity {
		return netip.Addr{}, ErrPoolExhausted
	}
	fake, ok := a.nextFreeLocked()
	if !ok {
		return netip.Addr{}, ErrPoolExhausted
	}
	mapping.Fake = fake
	mapping.Expires = now.Add(ttl)
	e := &entry{mapping: mapping}
	e.element = a.lru.PushFront(e)
	a.entries[fake] = e
	a.byKey[key] = e
	return fake, nil
}

func (a *Allocator) Lookup(fake netip.Addr) (Mapping, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.entries[fake]
	if !ok {
		return Mapping{}, false
	}
	if !a.now().Before(e.mapping.Expires) {
		if e.refs == 0 {
			a.remove(e)
			return Mapping{}, false
		}
		e.mapping.Expires = a.now().Add(time.Minute)
	}
	a.touch(e)
	return e.mapping, true
}

// Acquire pins a fake address while a connection is using it.
func (a *Allocator) Acquire(fake netip.Addr) (Mapping, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.entries[fake]
	if !ok {
		return Mapping{}, false
	}
	if !a.now().Before(e.mapping.Expires) {
		if e.refs == 0 {
			a.remove(e)
			return Mapping{}, false
		}
		e.mapping.Expires = a.now().Add(time.Minute)
	}
	e.refs++
	a.touch(e)
	return e.mapping, true
}

func (a *Allocator) Release(fake netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.entries[fake]; ok && e.refs > 0 {
		e.refs--
	}
}

// InvalidateIPs drops IP mappings whose target no longer satisfies keep.
func (a *Allocator) InvalidateIPs(keep func(netip.Addr) bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.entries {
		if e.mapping.Kind == KindIP && !keep(e.mapping.RealIP) {
			a.remove(e)
		}
	}
}

// ClearDomains drops fallback domain mappings after a policy change.
func (a *Allocator) ClearDomains() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.entries {
		if e.mapping.Kind == KindDomain {
			a.remove(e)
		}
	}
}

func (a *Allocator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireLocked(a.now())
	return len(a.entries)
}

func (a *Allocator) nextFreeLocked() (netip.Addr, bool) {
	start := a.first + 3
	end := a.last - 1
	n := a.cursor
	if n < start || n > end {
		n = start
	}
	for i := uint32(0); i < a.capacity; i++ {
		if n > end {
			n = start
		}
		if _, used := a.entries[uint32ToIP(n)]; !used {
			a.cursor = n + 1
			if a.cursor > end {
				a.cursor = start
			}
			return uint32ToIP(n), true
		}
		n++
	}
	return netip.Addr{}, false
}

func (a *Allocator) touch(e *entry) {
	a.lru.MoveToFront(e.element)
}

func (a *Allocator) remove(e *entry) {
	if e.mapping.Kind == KindIP {
		delete(a.byKey, "i:"+e.mapping.RealIP.String())
	} else {
		delete(a.byKey, "d:"+e.mapping.Domain)
	}
	delete(a.entries, e.mapping.Fake)
	a.lru.Remove(e.element)
}

func (a *Allocator) expireLocked(now time.Time) {
	for _, e := range a.entries {
		if !now.Before(e.mapping.Expires) && e.refs == 0 {
			a.remove(e)
		}
	}
}

func (a *Allocator) evictLocked() {
	for el := a.lru.Back(); el != nil; el = el.Prev() {
		e := el.Value.(*entry)
		if e.refs == 0 {
			a.remove(e)
			return
		}
	}
}

func normalizeDomain(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func ipToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIP(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}
