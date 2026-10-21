package sharedstate

import (
	"context"
	"sync"
	"time"
)

// OIDCFlow 是 OIDC 登录/绑定流程的服务端状态：state 为键，nonce/PKCE
// verifier/mode/发起用户仅存服务端（Redis 键为 sha256(state)）。
type OIDCFlow struct {
	Mode      string    `json:"mode"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"`
	UserID    uint64    `json:"uid,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// FlowStore 是 OIDC flow 的共享存储。Put 清理过期流程后若仍达到 capacity
// 则拒绝（不淘汰仍在有效期的流程）；Take 单次消费（不存在/过期 → nil）。
type FlowStore interface {
	HasCapacity(ctx context.Context, capacity int) (bool, error)
	Put(ctx context.Context, state string, flow OIDCFlow, capacity int, ttl time.Duration) (bool, error)
	Take(ctx context.Context, state string) (*OIDCFlow, error)
}

// MemoryFlowStore 是单实例实现（默认）。
type MemoryFlowStore struct {
	mu    sync.Mutex
	now   func() time.Time
	flows map[string]OIDCFlow
}

// NewMemoryFlowStore 创建内存 flow 存储（系统时钟）。
func NewMemoryFlowStore() *MemoryFlowStore {
	return NewMemoryFlowStoreWithClock(time.Now)
}

// NewMemoryFlowStoreWithClock 允许测试注入时钟以验证 TTL。
func NewMemoryFlowStoreWithClock(now func() time.Time) *MemoryFlowStore {
	return &MemoryFlowStore{now: now, flows: make(map[string]OIDCFlow)}
}

func (m *MemoryFlowStore) sweepLocked(now time.Time) {
	for k, f := range m.flows {
		if now.After(f.ExpiresAt) {
			delete(m.flows, k)
		}
	}
}

func (m *MemoryFlowStore) HasCapacity(_ context.Context, capacity int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(m.now())
	return len(m.flows) < capacity, nil
}

func (m *MemoryFlowStore) Put(_ context.Context, state string, flow OIDCFlow, capacity int, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(m.now())
	if len(m.flows) >= capacity {
		return false, nil
	}
	m.flows[state] = flow
	return true, nil
}

func (m *MemoryFlowStore) Take(_ context.Context, state string) (*OIDCFlow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.flows[state]
	if !ok {
		return nil, nil
	}
	delete(m.flows, state)
	if m.now().After(f.ExpiresAt) {
		return nil, nil
	}
	return &f, nil
}
