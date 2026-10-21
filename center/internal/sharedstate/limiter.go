package sharedstate

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// 登录防护参数（与原内存实现一致）：
// IP 渐进延时（每次失败 +250ms，封顶 3s）与单用户 10 次失败/15m 锁定。
const (
	LoginDelayStep = 250 * time.Millisecond
	MaxLoginDelay  = 3 * time.Second
	FailureWindow  = 15 * time.Minute
	MaxUserFails   = 10

	maxRateBuckets = 4096 // 内存桶表上限（超过时清理过期桶）

	// maxFailureEntries 限制内存失败计数条目数（IP/用户键）。写入前按需
	// 清理过期条目；仍超限时淘汰最久未失败条目，保证内存模式不会无限增长。
	maxFailureEntries = 4096
)

// Limiter 是认证限流与登录失败计数的共享抽象。Allow 是按 key 的固定窗口
// 限流；Failure* 系列实现登录 IP 延时与用户锁定。Redis 实现异常必须由
// 调用方 fail-closed 处理。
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

// MemoryLimiter 是单实例实现（与 T1–T3 行为一致）。
type MemoryLimiter struct {
	mu       sync.Mutex
	failures map[string]*memLoginFailure
	rates    map[string]*memRateBucket
}

// NewMemoryLimiter 创建内存限流器。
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
		// 全部未过期时淘汰最久未失败的条目，防止攻击者用随机键撑爆内存。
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

// sweepFailuresLocked 删除超过失败窗口的条目（调用方持有锁）。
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
