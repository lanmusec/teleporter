// Package sharedstate 提供 olreg 多实例共享的运行期状态：HTTP 会话、认证
// 限流/登录失败计数、OIDC 流程与后台任务锁。默认 memory 实现保持单实例
// 语义；redis 实现用于 HA（实例间立即共享/撤销）。Redis 故障时调用方必须
// fail-closed（认证 503 storage_unavailable），绝不回退到进程内状态。
package sharedstate

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

const (
	// SessionIdleTTL 是空闲会话上限（每次请求刷新）。
	SessionIdleTTL = 30 * time.Minute
	// SessionAbsoluteTTL 是会话绝对有效期（创建起算，不续期）。
	SessionAbsoluteTTL = 12 * time.Hour
	// sessionTouchInterval 限制 Redis 会话 LastSeen 的写入频率（内存实现
	// 逐请求刷新，保持原有行为）。
	sessionTouchInterval = time.Minute

	// revocationTTL 是"用户撤销时间戳"的保留时长：必须比任何可能携带较早
	// authAt 的会话活得更久（绝对 TTL + 1h 余量）。
	revocationTTL = SessionAbsoluteTTL + time.Hour
)

// ErrSessionRevoked 表示 Create 的认证时间（凭据验证开始时刻）不晚于该用户
// 最近一次全量撤销：登录/轮换与撤销并发时拒绝签发，绝不复活已撤销凭据。
var ErrSessionRevoked = errors.New("sharedstate: session revoked during authentication")

// Session 是会话记录；角色每次请求按团队成员关系实时解析，会话中的 Role
// 仅用于展示/断言当前作用域。
type Session struct {
	UserID       uint64         `json:"uid"`
	Username     string         `json:"username"`
	ActiveTeamID uint64         `json:"active_team_id"`
	Role         store.TeamRole `json:"role,omitempty"`
	Method       string         `json:"method"`
	CreatedAt    time.Time      `json:"created_at"`
	LastSeen     time.Time      `json:"last_seen"`
	ExpiresAt    time.Time      `json:"expires_at"`
}

// SessionStore 是会话后端抽象。token 为浏览器 Cookie 中的原始令牌；实现
// 负责派生存储键（Redis 只保存 sha256(token)）。
//
// Create 接收 authAt（凭据验证开始时刻，由调用方在密码/身份校验之前捕获），
// 在写入前执行单用户并发上限（maxPerUser<=0 表示不限），淘汰最旧会话；
// 若该用户最近一次全量撤销（DeleteByUser/DeleteByTeam/DeleteByTeamUser）
// 的时间 >= authAt，则原子拒绝并返回 ErrSessionRevoked（不留下会话键/索引）。
// 当前会话的重签发（轮换）在撤销之后进行，调用方传入撤销之后的当前时间。
// Get 校验绝对过期与空闲过期，过期会话被删除并返回 ok=false；
// Touch 刷新 LastSeen（Redis 实现按固定间隔节流）；DeleteByTeam 撤销
// active_team=teamID 的全部会话并为受影响用户设置撤销时间戳；
// DeleteByTeamUser 撤销某用户在指定团队的会话（成员移除/降权回收），
// exceptToken 非空时保留该会话。撤销时间戳只用于拒绝 Create 竞态，
// 不阻止新凭据（authAt 晚于撤销）登录。
type SessionStore interface {
	Create(ctx context.Context, token string, sess Session, authAt time.Time, maxPerUser int) error
	Get(ctx context.Context, token string, now time.Time) (Session, bool, error)
	Touch(ctx context.Context, token string, at time.Time) error
	Delete(ctx context.Context, token string) error
	DeleteByUser(ctx context.Context, userID uint64, exceptToken string) error
	DeleteByTeam(ctx context.Context, teamID uint64) error
	DeleteByTeamUser(ctx context.Context, teamID, userID uint64, exceptToken string) error
	Close(ctx context.Context) error
}

// MemorySessionStore 是单实例实现，语义与 T1–T3 的进程内 map 一致。
type MemorySessionStore struct {
	mu       sync.Mutex
	sessions map[string]Session
	revoked  map[uint64]time.Time
}

// NewMemorySessionStore 创建内存会话存储。
func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{
		sessions: make(map[string]Session),
		revoked:  make(map[uint64]time.Time),
	}
}

type memSessionCand struct {
	token string
	at    time.Time
}

func (m *MemorySessionStore) Create(_ context.Context, token string, sess Session, authAt time.Time, maxPerUser int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.sweepLocked(now)
	if revokedAt, ok := m.revoked[sess.UserID]; ok && !revokedAt.Before(authAt) {
		return ErrSessionRevoked
	}
	if maxPerUser > 0 {
		var mine []memSessionCand
		for t, s := range m.sessions {
			if s.UserID == sess.UserID {
				mine = append(mine, memSessionCand{t, s.CreatedAt})
			}
		}
		sort.Slice(mine, func(i, j int) bool {
			if mine[i].at.Equal(mine[j].at) {
				return mine[i].token < mine[j].token
			}
			return mine[i].at.Before(mine[j].at)
		})
		for len(mine) >= maxPerUser {
			delete(m.sessions, mine[0].token)
			mine = mine[1:]
		}
	}
	m.sessions[token] = sess
	return nil
}

func (m *MemorySessionStore) Get(_ context.Context, token string, now time.Time) (Session, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[token]
	if !ok {
		return Session{}, false, nil
	}
	if now.After(s.ExpiresAt) || now.Sub(s.LastSeen) > SessionIdleTTL {
		delete(m.sessions, token)
		return Session{}, false, nil
	}
	return s, true, nil
}

func (m *MemorySessionStore) Touch(_ context.Context, token string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[token]; ok {
		s.LastSeen = at
		m.sessions[token] = s
	}
	return nil
}

func (m *MemorySessionStore) Delete(_ context.Context, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, token)
	return nil
}

func (m *MemorySessionStore) DeleteByUser(_ context.Context, userID uint64, exceptToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// 先记录撤销时间戳，再删除会话：与 Create 的互斥临界区保证二者不会
	// 交错（同一把锁），并发登录要么被时间戳拒绝，要么已被枚举删除。
	m.revoked[userID] = time.Now()
	for t, s := range m.sessions {
		if s.UserID == userID && t != exceptToken {
			delete(m.sessions, t)
		}
	}
	return nil
}

func (m *MemorySessionStore) DeleteByTeam(_ context.Context, teamID uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for t, s := range m.sessions {
		if s.ActiveTeamID == teamID {
			m.revoked[s.UserID] = now
			delete(m.sessions, t)
		}
	}
	return nil
}

func (m *MemorySessionStore) DeleteByTeamUser(_ context.Context, teamID, userID uint64, exceptToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// 与 DeleteByUser 相同：先记录（即使本次没有匹配会话也安全，保证与并发
	// Create 的先后关系）。
	m.revoked[userID] = time.Now()
	for t, s := range m.sessions {
		if s.ActiveTeamID == teamID && s.UserID == userID && t != exceptToken {
			delete(m.sessions, t)
		}
	}
	return nil
}

func (m *MemorySessionStore) Close(context.Context) error { return nil }

func (m *MemorySessionStore) sweepLocked(now time.Time) {
	for t, s := range m.sessions {
		if now.After(s.ExpiresAt) || now.Sub(s.LastSeen) > SessionIdleTTL {
			delete(m.sessions, t)
		}
	}
	// 撤销时间戳只需保留 revocationTTL（覆盖任何可能携带旧 authAt 的会话）。
	for uid, at := range m.revoked {
		if now.Sub(at) > revocationTTL {
			delete(m.revoked, uid)
		}
	}
}
