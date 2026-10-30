package sharedstate

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Login protection parameters (matching the original in-memory implementation):
// progressive IP delay (+250ms per failure, capped at 3s) and a 10-failure/15m
// lockout per user.
const (
	LoginDelayStep = 250 * time.Millisecond
	MaxLoginDelay  = 3 * time.Second
	FailureWindow  = 15 * time.Minute
	MaxUserFails   = 10

	maxRateBuckets = 4096 // in-memory bucket table cap (expired buckets are swept when exceeded)

	// maxFailureEntries bounds the in-memory failure entries (IP/user keys).
	// Expired entries are swept on demand before writes; if still over the limit,
	// the least recently failed entry is evicted so memory mode cannot grow
	// unbounded.
	maxFailureEntries = 4096
)

// Limiter is the shared abstraction for auth rate limiting and login failure
// counting. Allow is fixed-window rate limiting by key; the Failure* family
// implements login IP delay and user lockout. Redis implementation failures must
// be handled fail-closed by the caller.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
	FailureDelay(ctx context.Context, ip string) (time.Duration, error)
	RecordFailure(ctx context.Context, key string) error
	UserLocked(ctx context.Context, userID uint64) (bool, error)
	ResetFailures(ctx context.Context, keys ...string) error
}

type memRateBucket struct {
	count int
	start time.Time
}

type memLoginFailure struct {
	count int
	last  time.Time
}

// MemoryLimiter is the single-instance implementation (behavior matches T1–T3).
type MemoryLimiter struct {
	mu       sync.Mutex
	failures map[string]*memLoginFailure
	rates    map[string]*memRateBucket
}

// NewMemoryLimiter creates an in-memory limiter.
func NewMemoryLimiter() *MemoryLimiter {
	return &MemoryLimiter{
		failures: make(map[string]*memLoginFailure),
		rates:    make(map[string]*memRateBucket),
	}
}

func (m *MemoryLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, error) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, ok := m.rates[key]; ok {
		if now.Sub(b.start) < window {
			if b.count >= limit {
				return false, nil
			}
			b.count++
			return true, nil
		}
	}
	if len(m.rates) >= maxRateBuckets {
		for k, b := range m.rates {
			if now.Sub(b.start) >= window {
				delete(m.rates, k)
			}
		}
	}
	m.rates[key] = &memRateBucket{count: 1, start: now}
	return true, nil
}

func (m *MemoryLimiter) FailureDelay(_ context.Context, ip string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.failures["ip:"+ip]
	if !ok {
		return 0, nil
	}
	if time.Since(f.last) > FailureWindow {
		delete(m.failures, "ip:"+ip)
		return 0, nil
	}
	return failureDelayFor(f.count), nil
}

func (m *MemoryLimiter) RecordFailure(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if _, ok := m.failures[key]; !ok && len(m.failures) >= maxFailureEntries {
		m.sweepFailuresLocked(now)
		// If none are expired, evict the least recently failed entry so an
		// attacker cannot exhaust memory with random keys.
		for len(m.failures) >= maxFailureEntries {
			var oldestKey string
			var oldest time.Time
			for k, f := range m.failures {
				if oldestKey == "" || f.last.Before(oldest) {
					oldestKey, oldest = k, f.last
				}
			}
			delete(m.failures, oldestKey)
		}
	}
	f, ok := m.failures[key]
	if !ok || now.Sub(f.last) > FailureWindow {
		m.failures[key] = &memLoginFailure{count: 1, last: now}
		return nil
	}
	f.count++
	f.last = now
	return nil
}

func (m *MemoryLimiter) UserLocked(_ context.Context, userID uint64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := "user:" + fmt.Sprint(userID)
	f, ok := m.failures[key]
	if !ok {
		return false, nil
	}
	if time.Since(f.last) > FailureWindow {
		delete(m.failures, key)
		return false, nil
	}
	return f.count >= MaxUserFails, nil
}

// sweepFailuresLocked deletes entries older than the failure window (caller holds the lock).
func (m *MemoryLimiter) sweepFailuresLocked(now time.Time) {
	for k, f := range m.failures {
		if now.Sub(f.last) > FailureWindow {
			delete(m.failures, k)
		}
	}
}

func (m *MemoryLimiter) ResetFailures(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.failures, k)
	}
	return nil
}

func failureDelayFor(count int) time.Duration {
	d := time.Duration(count) * LoginDelayStep
	if d > MaxLoginDelay {
		d = MaxLoginDelay
	}
	return d
}
