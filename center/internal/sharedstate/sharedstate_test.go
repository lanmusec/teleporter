package sharedstate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func newTestRedisStore(t *testing.T) (*RedisSessionStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client, err := NewRedisClient(context.Background(), RedisConfig{Addr: mr.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return NewRedisSessionStore(client), mr
}

func testSession(uid uint64, created time.Time) Session {
	return Session{
		UserID:    uid,
		Username:  "user",
		Method:    "local",
		CreatedAt: created,
		LastSeen:  created,
		ExpiresAt: created.Add(SessionAbsoluteTTL),
	}
}

func TestRedisSessionLifecycle(t *testing.T) {
	rs, mr := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	const token = "raw-session-token"
	if err := rs.Create(ctx, token, testSession(1, now), now, 5); err != nil {
		t.Fatal(err)
	}
	foundHash := false
	for _, k := range mr.Keys() {
		if strings.Contains(k, token) {
			t.Fatalf("raw token leaked into Redis key %q", k)
		}
		if k == sessionPrefix+tokenKeyHash(token) {
			foundHash = true
		}
	}
	if !foundHash {
		t.Fatalf("hashed session key missing, keys = %v", mr.Keys())
	}

	got, ok, err := rs.Get(ctx, token, now.Add(time.Minute))
	if err != nil || !ok || got.UserID != 1 || got.Username != "user" {
		t.Fatalf("get = %+v ok=%v err=%v", got, ok, err)
	}
	base := got.LastSeen
	if err := rs.Touch(ctx, token, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	got, _, _ = rs.Get(ctx, token, now.Add(30*time.Second))
	if !got.LastSeen.Equal(base) {
		t.Fatalf("throttled touch updated LastSeen: %v -> %v", base, got.LastSeen)
	}
	if err := rs.Touch(ctx, token, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, _, _ = rs.Get(ctx, token, now.Add(2*time.Minute))
	if got.LastSeen.UnixMilli() != now.Add(2*time.Minute).UnixMilli() {
		t.Fatalf("LastSeen = %v, want %v", got.LastSeen, now.Add(2*time.Minute))
	}
	if err := rs.Delete(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := rs.Get(ctx, token, now); ok {
		t.Fatal("deleted session still present")
	}
}

func TestRedisSessionCapEvictsOldest(t *testing.T) {
	rs, mr := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	var tokens []string
	for i := 0; i < 7; i++ {
		tok := "cap-token-" + string(rune('a'+i))
		tokens = append(tokens, tok)
		if err := rs.Create(ctx, tok, testSession(10, now.Add(time.Duration(i)*time.Second)), now, 5); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, ok, err := rs.Get(ctx, tokens[i], now); err != nil || ok {
			t.Fatalf("session %d should be evicted: ok=%v err=%v", i, ok, err)
		}
	}
	for i := 2; i < 7; i++ {
		if _, ok, err := rs.Get(ctx, tokens[i], now); err != nil || !ok {
			t.Fatalf("session %d should survive: ok=%v err=%v", i, ok, err)
		}
	}
	if members, err := mr.ZMembers(userIndex(10)); err != nil || len(members) != 5 {
		t.Fatalf("user index size = %d, %v", len(members), err)
	}
}

func TestRedisSessionIdleExpiry(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	if err := rs.Create(ctx, "tok", testSession(1, now), now, 0); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := rs.Get(ctx, "tok", now.Add(SessionIdleTTL+time.Minute)); ok {
		t.Fatal("idle-expired session still present")
	}
}

func TestRedisSessionDeleteIndexes(t *testing.T) {
	rs, mr := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	if err := rs.Create(ctx, "tok", testSession(1, now), now, 0); err != nil {
		t.Fatal(err)
	}
	if err := rs.Delete(ctx, "tok"); err != nil {
		t.Fatal(err)
	}
	if members, _ := mr.ZMembers(userIndex(1)); len(members) != 0 {
		t.Fatalf("user index not cleaned: %v", members)
	}
}

func TestRedisSessionRevocationTimestamp(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	if err := rs.Create(ctx, "old", testSession(1, now), now, 0); err != nil {
		t.Fatal(err)
	}
	if err := rs.DeleteByUser(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := rs.Get(ctx, "old", now); ok {
		t.Fatal("revoked session still present")
	}
	if err := rs.Create(ctx, "race", testSession(1, now), now.Add(-time.Second), 0); err != ErrSessionRevoked {
		t.Fatalf("Create with old authAt = %v, want ErrSessionRevoked", err)
	}
	if err := rs.Create(ctx, "new", testSession(1, now), now.Add(time.Second), 0); err != nil {
		t.Fatalf("Create after revocation = %v", err)
	}
}

func TestMemorySessionRevocation(t *testing.T) {
	ms := NewMemorySessionStore()
	ctx := context.Background()
	now := time.Now()
	if err := ms.Create(ctx, "a", testSession(1, now), now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ms.Create(ctx, "b", testSession(1, now), now, 0); err != nil {
		t.Fatal(err)
	}
	if err := ms.DeleteByUser(ctx, 1, "a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ms.Get(ctx, "b", now); ok {
		t.Fatal("non-excepted session survived DeleteByUser")
	}
	if _, ok, _ := ms.Get(ctx, "a", now); !ok {
		t.Fatal("excepted session was removed")
	}
	if err := ms.Create(ctx, "race", testSession(1, now), now.Add(-time.Second), 0); err != ErrSessionRevoked {
		t.Fatalf("Create with old authAt = %v, want ErrSessionRevoked", err)
	}
}

func TestRedisLimiterShared(t *testing.T) {
	mr := miniredis.RunT(t)
	client, err := NewRedisClient(context.Background(), RedisConfig{Addr: mr.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	a, b := NewRedisLimiter(client), NewRedisLimiter(client)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		ok, err := a.Allow(ctx, "login", 3, time.Minute)
		if err != nil || !ok {
			t.Fatalf("allow %d = %v, %v", i, ok, err)
		}
	}
	if ok, _ := b.Allow(ctx, "login", 3, time.Minute); ok {
		t.Fatal("limit not shared across instances")
	}
	if err := a.RecordFailure(ctx, "user:1"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.FailureDelay(ctx, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := b.ResetFailures(ctx, "user:1"); err != nil {
		t.Fatal(err)
	}
}

func TestRedisLock(t *testing.T) {
	mr := miniredis.RunT(t)
	client, err := NewRedisClient(context.Background(), RedisConfig{Addr: mr.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	a, err := NewRedisLock(client, "cleanup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRedisLock(client, "cleanup", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := a.TryLock(ctx)
	if err != nil || !ok {
		t.Fatalf("first lock = %v, %v", ok, err)
	}
	if ok, _ := b.TryLock(ctx); ok {
		t.Fatal("second lock acquired while held")
	}
	if err := a.Unlock(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, _ := b.TryLock(ctx); !ok {
		t.Fatal("lock not released")
	}
}
