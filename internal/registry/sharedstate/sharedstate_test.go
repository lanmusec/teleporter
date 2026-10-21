package sharedstate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/lanmusec/teleporter/internal/registry/store"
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

func testSession(uid, tid uint64, created time.Time) Session {
	return Session{
		UserID:       uid,
		Username:     "user",
		ActiveTeamID: tid,
		Role:         store.RoleOwner,
		Method:       "local",
		CreatedAt:    created,
		LastSeen:     created,
		ExpiresAt:    created.Add(SessionAbsoluteTTL),
	}
}

func TestRedisSessionLifecycle(t *testing.T) {
	rs, mr := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	const token = "raw-session-token"
	if err := rs.Create(ctx, token, testSession(1, 2, now), now, 5); err != nil {
		t.Fatal(err)
	}
	// 原始 token 绝不出现在键中；键为 sha256(token)。
	keys := mr.Keys()
	var foundHash bool
	for _, k := range keys {
		if strings.Contains(k, token) {
			t.Fatalf("raw token leaked into Redis key %q", k)
		}
		if k == sessionPrefix+tokenKeyHash(token) {
			foundHash = true
		}
	}
	if !foundHash {
		t.Fatalf("hashed session key missing, keys = %v", keys)
	}

	got, ok, err := rs.Get(ctx, token, now.Add(time.Minute))
	if err != nil || !ok || got.UserID != 1 || got.ActiveTeamID != 2 || got.Role != store.RoleOwner {
		t.Fatalf("get = %+v ok=%v err=%v", got, ok, err)
	}
	// Touch 节流：1 分钟内不再写 LastSeen。
	base := got.LastSeen
	if err := rs.Touch(ctx, token, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	got, _, _ = rs.Get(ctx, token, now.Add(30*time.Second))
	if !got.LastSeen.Equal(base) {
		t.Fatalf("throttled touch updated LastSeen: %v -> %v", base, got.LastSeen)
	}
	// 超过节流间隔后刷新。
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
		if err := rs.Create(ctx, tok, testSession(10, 20, now.Add(time.Duration(i)*time.Second)), now, 5); err != nil {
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

func TestRedisSessionCapNeverEvictsNewest(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	// 五个同 CreatedAt 会话：ZSET 按 member（sha 摘要）字典序排序。
	var minHash string
	for i := 0; i < 5; i++ {
		tok := "tie-old-" + string(rune('a'+i))
		h := tokenKeyHash(tok)
		if minHash == "" || h < minHash {
			minHash = h
		}
		if err := rs.Create(ctx, tok, testSession(30, 40, now), now, 5); err != nil {
			t.Fatal(err)
		}
	}
	// 找一个摘要更小的新 token：若脚本先 ZADD 再按序淘汰，新会话会被误删。
	var newTok string
	for i := 0; i < 10000; i++ {
		tok := fmt.Sprintf("tie-new-%d", i)
		if tokenKeyHash(tok) < minHash {
			newTok = tok
			break
		}
	}
	if newTok == "" {
		t.Fatal("could not find token with smaller hash")
	}
	if err := rs.Create(ctx, newTok, testSession(30, 40, now), now, 5); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := rs.Get(ctx, newTok, now); err != nil || !ok {
		t.Fatalf("newest session evicted on cap: ok=%v err=%v", ok, err)
	}
	alive := 0
	for _, tok := range []string{"tie-old-a", "tie-old-b", "tie-old-c", "tie-old-d", "tie-old-e"} {
		if _, ok, _ := rs.Get(ctx, tok, now); ok {
			alive++
		}
	}
	if alive != 4 {
		t.Fatalf("old sessions alive = %d, want 4", alive)
	}
}

func TestRedisSessionDeleteIndexes(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	create := func(tok string, uid, tid uint64) {
		t.Helper()
		// authAt 取当前时间：本测试会在撤销之后继续创建会话（模拟重新登录）。
		if err := rs.Create(ctx, tok, testSession(uid, tid, now), time.Now().Add(time.Millisecond), 5); err != nil {
			t.Fatal(err)
		}
	}
	create("u1t1", 1, 10)
	create("u1t2", 1, 11)
	create("u2t1", 2, 10)
	create("u3t1", 3, 10)

	// 撤销用户 1（保留 u1t2）。
	if err := rs.DeleteByUser(ctx, 1, "u1t2"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := rs.Get(ctx, "u1t1", now); ok {
		t.Fatal("DeleteByUser kept session")
	}
	if _, ok, _ := rs.Get(ctx, "u1t2", now); !ok {
		t.Fatal("DeleteByUser revoked exception session")
	}
	if _, ok, _ := rs.Get(ctx, "u2t1", now); !ok {
		t.Fatal("DeleteByUser revoked other user")
	}

	// 撤销团队 10 的全部会话。
	create("u1t1b", 1, 10)
	if err := rs.DeleteByTeam(ctx, 10); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"u1t1b", "u2t1", "u3t1"} {
		if _, ok, _ := rs.Get(ctx, tok, now); ok {
			t.Fatalf("DeleteByTeam kept %s", tok)
		}
	}
	if _, ok, _ := rs.Get(ctx, "u1t2", now); !ok {
		t.Fatal("DeleteByTeam revoked other team")
	}

	// 撤销（团队 11, 用户 1）的会话。
	create("u1t1c", 1, 10)
	create("u2t2", 2, 11)
	if err := rs.DeleteByTeamUser(ctx, 11, 1, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := rs.Get(ctx, "u1t2", now); ok {
		t.Fatal("DeleteByTeamUser kept target")
	}
	if _, ok, _ := rs.Get(ctx, "u1t1c", now); !ok {
		t.Fatal("DeleteByTeamUser revoked other team")
	}
	if _, ok, _ := rs.Get(ctx, "u2t2", now); !ok {
		t.Fatal("DeleteByTeamUser revoked other user")
	}
}

func TestRedisSessionIdleExpiry(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	s := testSession(1, 2, now)
	s.LastSeen = now.Add(-SessionIdleTTL - time.Minute)
	if err := rs.Create(ctx, "idle-token", s, now, 5); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := rs.Get(ctx, "idle-token", now); err != nil || ok {
		t.Fatalf("idle session accepted: ok=%v err=%v", ok, err)
	}
}

// TestRedisIndexTTLNotShortened 复现 rotateSession 的 TTL 缩短缺陷：临近过期
// 的会话轮换后，user/team 索引的 TTL 不得小于长寿命会话；否则索引先过期，
// DeleteByUser/DeleteByTeam 会漏删仍存活的会话。
func TestRedisIndexTTLNotShortened(t *testing.T) {
	ctx := context.Background()

	setup := func(t *testing.T) (*RedisSessionStore, *miniredis.Miniredis, time.Time) {
		t.Helper()
		rs, mr := newTestRedisStore(t)
		now := time.Now()
		// 长寿命会话（12h）先写入索引。
		if err := rs.Create(ctx, "long", testSession(1, 10, now), now, 5); err != nil {
			t.Fatal(err)
		}
		// 模拟 rotateSession：短寿命会话（绝对过期只剩 10 分钟）同一用户/团队。
		short := testSession(1, 10, now)
		short.ExpiresAt = now.Add(10 * time.Minute)
		if err := rs.Create(ctx, "short", short, time.Now(), 5); err != nil {
			t.Fatal(err)
		}
		return rs, mr, now
	}

	t.Run("DeleteByUser", func(t *testing.T) {
		rs, mr, now := setup(t)
		for _, key := range []string{userIndex(1), teamIndex(10), teamUserIndex(10, 1)} {
			if ttl := mr.TTL(key); ttl < SessionAbsoluteTTL {
				t.Fatalf("index %s TTL shortened to %v", key, ttl)
			}
		}
		// 越过短索引原本会过期的时刻（短会话 + 1h slack），但长会话仍有效。
		mr.FastForward(2 * time.Hour)
		rs.DeleteByUser(ctx, 1, "")
		if _, ok, err := rs.Get(ctx, "long", now.Add(time.Minute)); err != nil || ok {
			t.Fatalf("DeleteByUser missed live long session: ok=%v err=%v", ok, err)
		}
	})

	t.Run("DeleteByTeam", func(t *testing.T) {
		rs, mr, now := setup(t)
		// 另一用户短会话：team 索引同样不得被缩短。
		short2 := testSession(2, 10, now)
		short2.ExpiresAt = now.Add(10 * time.Minute)
		if err := rs.Create(ctx, "short2", short2, time.Now(), 5); err != nil {
			t.Fatal(err)
		}
		mr.FastForward(2 * time.Hour)
		rs.DeleteByTeam(ctx, 10)
		if _, ok, err := rs.Get(ctx, "long", now.Add(time.Minute)); err != nil || ok {
			t.Fatalf("DeleteByTeam missed live long session: ok=%v err=%v", ok, err)
		}
	})
}

// TestRedisSessionRevocationTimestamp 撤销时间戳：验证期间发生撤销的登录被
// 原子拒绝（无残留键/索引），撤销后的新登录/当前会话轮换允许。
func TestRedisSessionRevocationTimestamp(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	authAt := now
	if err := rs.Create(ctx, "login-old", testSession(1, 10, now), authAt, 5); err != nil {
		t.Fatal(err)
	}
	if err := rs.DeleteByUser(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	// 与撤销"近同时"的登录：authAt 早于撤销时间 → 拒绝且不写会话/索引。
	if err := rs.Create(ctx, "login-race", testSession(1, 10, now), authAt, 5); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("raced login = %v, want ErrSessionRevoked", err)
	}
	if _, ok, _ := rs.Get(ctx, "login-race", now); ok {
		t.Fatal("rejected session left a session key")
	}
	if n, _ := rs.client.ZCard(ctx, userIndex(1)).Result(); n != 0 {
		t.Fatalf("rejected session left user index entries: %d", n)
	}
	// 撤销之后的新凭据登录允许。
	if err := rs.Create(ctx, "login-new", testSession(1, 10, now), time.Now().Add(time.Millisecond), 5); err != nil {
		t.Fatalf("login after revoke = %v", err)
	}
	// 当前会话（exceptToken）在撤销后轮换：时间取撤销之后，允许。
	if err := rs.DeleteByUser(ctx, 1, "login-new"); err != nil {
		t.Fatal(err)
	}
	if err := rs.Create(ctx, "rotated", testSession(1, 10, now), time.Now().Add(time.Millisecond), 5); err != nil {
		t.Fatalf("rotate current session after revoke = %v", err)
	}
}

// TestRedisDeleteByTeamRevokes 团队撤销为受影响用户写撤销时间戳；其它团队
// 用户不受影响；撤销后的登录允许。
func TestRedisDeleteByTeamRevokes(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	old := now
	for _, s := range []struct {
		tok string
		uid uint64
		tid uint64
	}{{"a1", 1, 10}, {"b1", 2, 10}, {"c1", 3, 11}} {
		if err := rs.Create(ctx, s.tok, testSession(s.uid, s.tid, now), old, 5); err != nil {
			t.Fatal(err)
		}
	}
	if err := rs.DeleteByTeam(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if err := rs.Create(ctx, "a2", testSession(1, 10, now), old, 5); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("team-revoked user create = %v, want ErrSessionRevoked", err)
	}
	if err := rs.Create(ctx, "b2", testSession(2, 10, now), old, 5); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("team-revoked user2 create = %v, want ErrSessionRevoked", err)
	}
	if err := rs.Create(ctx, "c2", testSession(3, 11, now), old, 5); err != nil {
		t.Fatalf("unaffected user create = %v", err)
	}
	if err := rs.Create(ctx, "a3", testSession(1, 10, now), time.Now().Add(time.Millisecond), 5); err != nil {
		t.Fatalf("fresh login after team revoke = %v", err)
	}
}

// TestRedisConcurrentCreateVsRevoke 并发 Create（旧 authAt）与 DeleteByUser：
// 结束后不得有任何会话存活（撤销前写入的被删除，撤销后写入的被拒绝）。
func TestRedisConcurrentCreateVsRevoke(t *testing.T) {
	rs, _ := newTestRedisStore(t)
	ctx := context.Background()
	now := time.Now()
	authAt := now
	var wg sync.WaitGroup
	tokens := make([]string, 20)
	for i := range tokens {
		tokens[i] = fmt.Sprintf("race-%d", i)
		wg.Add(1)
		go func(tok string) {
			defer wg.Done()
			_ = rs.Create(ctx, tok, testSession(1, 10, now), authAt, 5)
		}(tokens[i])
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := rs.DeleteByUser(ctx, 1, ""); err != nil {
			t.Errorf("DeleteByUser: %v", err)
		}
	}()
	wg.Wait()
	for _, tok := range tokens {
		if _, ok, err := rs.Get(ctx, tok, now); err != nil || ok {
			t.Fatalf("session %s survived concurrent revoke: ok=%v err=%v", tok, ok, err)
		}
	}
}

// TestMemorySessionRevocation 内存后端的撤销时间戳与 Redis 语义一致。
func TestMemorySessionRevocation(t *testing.T) {
	ms := NewMemorySessionStore()
	ctx := context.Background()
	now := time.Now()
	authAt := now
	if err := ms.Create(ctx, "old", testSession(1, 10, now), authAt, 5); err != nil {
		t.Fatal(err)
	}
	if err := ms.DeleteByUser(ctx, 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := ms.Create(ctx, "race", testSession(1, 10, now), authAt, 5); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("raced create = %v, want ErrSessionRevoked", err)
	}
	if err := ms.Create(ctx, "new", testSession(1, 10, now), time.Now().Add(time.Millisecond), 5); err != nil {
		t.Fatalf("create after revoke = %v", err)
	}
	// 当前会话轮换（撤销之后时间）允许。
	if err := ms.DeleteByUser(ctx, 1, "new"); err != nil {
		t.Fatal(err)
	}
	if err := ms.Create(ctx, "rotated", testSession(1, 10, now), time.Now().Add(time.Millisecond), 5); err != nil {
		t.Fatalf("rotate after revoke = %v", err)
	}
	// 团队撤销覆盖受影响用户，不影响其它团队。
	if err := ms.Create(ctx, "b", testSession(2, 10, now), time.Now(), 5); err != nil {
		t.Fatal(err)
	}
	if err := ms.Create(ctx, "c", testSession(3, 11, now), time.Now(), 5); err != nil {
		t.Fatal(err)
	}
	if err := ms.DeleteByTeamUser(ctx, 10, 2, ""); err != nil {
		t.Fatal(err)
	}
	if err := ms.Create(ctx, "b2", testSession(2, 10, now), time.Now().Add(-time.Second), 5); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("team-user revoke create = %v, want ErrSessionRevoked", err)
	}
	if err := ms.Create(ctx, "c2", testSession(3, 11, now), time.Now().Add(-time.Second), 5); err != nil {
		t.Fatalf("unaffected create = %v", err)
	}
}

// TestMemoryLimiterFailureMapBounded 内存失败计数表不会无界增长：过期条目在
// 达到上限时清理，全部未过期时淘汰最久条目。
func TestMemoryLimiterFailureMapBounded(t *testing.T) {
	ml := NewMemoryLimiter()
	ctx := context.Background()
	now := time.Now()
	ml.mu.Lock()
	for i := 0; i < maxFailureEntries; i++ {
		ml.failures[fmt.Sprintf("ip:stale-%d", i)] = &memLoginFailure{count: 1, last: now.Add(-2 * FailureWindow)}
	}
	ml.mu.Unlock()
	// 达到上限后触发清理：过期条目全部移除，再写入新键。
	if err := ml.RecordFailure(ctx, "ip:new"); err != nil {
		t.Fatal(err)
	}
	ml.mu.Lock()
	if got := len(ml.failures); got != 1 {
		ml.mu.Unlock()
		t.Fatalf("failure map after expired sweep = %d, want 1", got)
	}
	// 未过期条目：达到上限后淘汰最久条目，保持有界。
	for i := 0; i < maxFailureEntries; i++ {
		ml.failures[fmt.Sprintf("ip:fresh-%d", i)] = &memLoginFailure{count: 1, last: now.Add(time.Duration(i) * time.Nanosecond)}
	}
	ml.mu.Unlock()
	if err := ml.RecordFailure(ctx, "ip:another"); err != nil {
		t.Fatal(err)
	}
	ml.mu.Lock()
	defer ml.mu.Unlock()
	if got := len(ml.failures); got > maxFailureEntries {
		t.Fatalf("failure map grew unbounded: %d", got)
	}
	if _, ok := ml.failures["ip:fresh-0"]; ok {
		t.Fatal("oldest failure entry was not evicted at cap")
	}
}

func TestRedisFlowStore(t *testing.T) {
	mr := miniredis.RunT(t)
	client, err := NewRedisClient(context.Background(), RedisConfig{Addr: mr.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	fs := NewRedisFlowStore(client)
	ctx := context.Background()

	flow := OIDCFlow{Mode: "login", Nonce: "n", Verifier: "v", ExpiresAt: time.Now().Add(10 * time.Minute)}
	ok, err := fs.Put(ctx, "state-a", flow, 2, 10*time.Minute)
	if err != nil || !ok {
		t.Fatalf("put = %v, %v", ok, err)
	}
	// 键为 sha256(state)，不存原始 state。
	for _, k := range mr.Keys() {
		if strings.Contains(k, "state-a") {
			t.Fatalf("raw state leaked into key %q", k)
		}
	}
	got, err := fs.Take(ctx, "state-a")
	if err != nil || got == nil || got.Nonce != "n" {
		t.Fatalf("take = %+v, %v", got, err)
	}
	// 单次消费。
	if got, err := fs.Take(ctx, "state-a"); err != nil || got != nil {
		t.Fatalf("second take = %+v, %v", got, err)
	}

	// 容量：满后拒绝但保留有效流程。
	if ok, _ := fs.Put(ctx, "state-b", flow, 2, 10*time.Minute); !ok {
		t.Fatal("put state-b")
	}
	if ok, _ := fs.Put(ctx, "state-c", flow, 2, 10*time.Minute); !ok {
		t.Fatal("put state-c")
	}
	if ok, _ := fs.Put(ctx, "state-d", flow, 2, 10*time.Minute); ok {
		t.Fatal("put beyond capacity accepted")
	}
	if got, _ := fs.Take(ctx, "state-b"); got == nil {
		t.Fatal("live flow evicted at capacity")
	}

	// TTL：过期键由 miniredis 淘汰，Take 视为不存在。
	if ok, _ := fs.Put(ctx, "state-e", flow, 2, 10*time.Minute); !ok {
		t.Fatal("put state-e")
	}
	mr.FastForward(11 * time.Minute)
	if got, err := fs.Take(ctx, "state-e"); err != nil || got != nil {
		t.Fatalf("expired flow = %+v, %v", got, err)
	}
}

func TestRedisLimiterShared(t *testing.T) {
	mr := miniredis.RunT(t)
	client, err := NewRedisClient(context.Background(), RedisConfig{Addr: mr.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	a := NewRedisLimiter(client)
	b := NewRedisLimiter(client) // 同一 Redis 的两个实例视图

	for i := 0; i < 3; i++ {
		ok, err := a.Allow(ctx, "signup:ip:1.2.3.4", 3, time.Minute)
		if err != nil || !ok {
			t.Fatalf("allow %d = %v %v", i, ok, err)
		}
	}
	if ok, err := b.Allow(ctx, "signup:ip:1.2.3.4", 3, time.Minute); err != nil || ok {
		t.Fatalf("shared limit not enforced on other instance: ok=%v err=%v", ok, err)
	}

	if d, err := b.FailureDelay(ctx, "1.2.3.4"); err != nil || d != 0 {
		t.Fatalf("initial delay = %v, %v", d, err)
	}
	for i := 0; i < 2; i++ {
		if err := a.RecordFailure(ctx, "ip:1.2.3.4"); err != nil {
			t.Fatal(err)
		}
	}
	if d, err := b.FailureDelay(ctx, "1.2.3.4"); err != nil || d != 2*LoginDelayStep {
		t.Fatalf("shared delay = %v, %v", d, err)
	}
	for i := 0; i < MaxUserFails; i++ {
		if err := b.RecordFailure(ctx, "user:7"); err != nil {
			t.Fatal(err)
		}
	}
	if locked, err := a.UserLocked(ctx, 7); err != nil || !locked {
		t.Fatalf("shared user lock = %v %v", locked, err)
	}
	if err := a.ResetFailures(ctx, "ip:1.2.3.4", "user:7"); err != nil {
		t.Fatal(err)
	}
	if d, _ := b.FailureDelay(ctx, "1.2.3.4"); d != 0 {
		t.Fatalf("delay after shared reset = %v", d)
	}
	if locked, _ := b.UserLocked(ctx, 7); locked {
		t.Fatal("user still locked after shared reset")
	}
}

func TestRedisLock(t *testing.T) {
	mr := miniredis.RunT(t)
	client, err := NewRedisClient(context.Background(), RedisConfig{Addr: mr.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	a, err := NewRedisLock(client, "cleanup-test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewRedisLock(client, "cleanup-test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ok, err := a.TryLock(ctx)
	if err != nil || !ok {
		t.Fatalf("lock a = %v %v", ok, err)
	}
	if ok, err := b.TryLock(ctx); err != nil || ok {
		t.Fatalf("lock b acquired held lock: %v %v", ok, err)
	}
	if err := a.Unlock(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, err := b.TryLock(ctx); err != nil || !ok {
		t.Fatalf("lock b after unlock = %v %v", ok, err)
	}
}
