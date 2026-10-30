// Package sharedstate provides tcenter's runtime state shared across instances:
// HTTP sessions, auth rate limiting/login failure counting, and background task
// locks. The default memory implementation keeps single-instance semantics; the
// redis implementation is for HA (immediate sharing/revocation across
// instances). On Redis failure, callers must fail closed (auth returns 503
// storage_unavailable) and never fall back to in-process state.
package sharedstate

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

const (
	// SessionIdleTTL is the idle session limit (refreshed on each request).
	SessionIdleTTL = 30 * time.Minute
	// SessionAbsoluteTTL is the absolute session lifetime (from creation, not renewed).
	SessionAbsoluteTTL = 12 * time.Hour
	// sessionTouchInterval limits how often the Redis session LastSeen is written
	// (the in-memory implementation refreshes per request, preserving prior behavior).
	sessionTouchInterval = time.Minute

	// revocationTTL is how long "user revocation timestamps" are kept: it must
	// outlive any session that could carry an earlier authAt (absolute TTL + 1h
	// of slack).
	revocationTTL = SessionAbsoluteTTL + time.Hour
)

// ErrSessionRevoked means Create's authentication time (when credential
// verification began) is not later than the user's most recent full revocation:
// when a login/rotation races a revocation, issuance is refused so revoked
// credentials never come back to life.
var ErrSessionRevoked = errors.New("sharedstate: session revoked during authentication")

// Session is a session record. The user role is not stored in the session: it is
// read from the users table on every request, so role downgrade/disable takes
// effect immediately without revoking sessions.
type Session struct {
	UserID    uint64    `json:"uid"`
	Username  string    `json:"username"`
	Method    string    `json:"method"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SessionStore is the session backend abstraction. token is the raw token from
// the browser Cookie; implementations derive the storage key (Redis stores only
// sha256(token)).
//
// Create receives authAt (when credential verification began, captured by the
// caller before password verification) and enforces the per-user concurrency cap
// before writing (maxPerUser<=0 means unlimited), evicting the oldest sessions.
// If the user's most recent full revocation time >= authAt, it atomically
// refuses and returns ErrSessionRevoked (leaving no session key/index behind).
// Get checks absolute and idle expiry; expired sessions are deleted and
// ok=false is returned. Touch refreshes LastSeen (the Redis implementation
// throttles it to a fixed interval); DeleteByUser revokes all sessions of a user
// (keeping the session named by exceptToken when non-empty). Revocation
// timestamps are only used to reject racing Create calls and do not block logins
// with new credentials (authAt later than the revocation).
type SessionStore interface {
	Create(ctx context.Context, token string, sess Session, authAt time.Time, maxPerUser int) error
	Get(ctx context.Context, token string, now time.Time) (Session, bool, error)
	Touch(ctx context.Context, token string, at time.Time) error
	Delete(ctx context.Context, token string) error
	DeleteByUser(ctx context.Context, userID uint64, exceptToken string) error
	Close(ctx context.Context) error
}

// MemorySessionStore is the single-instance implementation.
type MemorySessionStore struct {
	mu       sync.Mutex
	sessions map[string]Session
	revoked  map[uint64]time.Time
}

// NewMemorySessionStore creates an in-memory session store.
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
	// Record the revocation timestamp before deleting sessions: the mutex
	// critical section shared with Create guarantees they cannot interleave (same
	// lock), so a concurrent login is either rejected by the timestamp or already
	// removed by the enumeration.
	m.revoked[userID] = time.Now()
	for t, s := range m.sessions {
		if s.UserID == userID && t != exceptToken {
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
	// Revocation timestamps only need to be kept for revocationTTL (covering any session that could carry an old authAt).
	for uid, at := range m.revoked {
		if now.Sub(at) > revocationTTL {
			delete(m.revoked, uid)
		}
	}
}
