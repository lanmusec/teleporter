package sharedstate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisConfig is the shared-state Redis connection configuration. When TLS=true
// the system root certificates verify the server (ServerName is derived from the
// address hostname); Redis must be deployed on an internal/trusted network.
type RedisConfig struct {
	Addr     string `yaml:"addr"`
	Password string `yaml:"password"`
	DB       int    `yaml:"db"`
	TLS      bool   `yaml:"tls"`
}

const (
	redisPrefix        = "tp:"
	sessionPrefix      = redisPrefix + "sess:"
	redisDialTimeout   = 3 * time.Second
	redisIOTimeout     = 3 * time.Second
	redisPingTimeout   = 3 * time.Second
	sessionIndexSlack  = time.Hour
	cleanupLockPrefix  = redisPrefix + "lock:"
	redisLimiterPrefix = redisPrefix + "auth:"
)

// NewRedisClient creates and verifies a Redis connection (startup PING with a 3s
// timeout). On failure it returns an error: callers must refuse to start or
// construct auth (fail-closed).
func NewRedisClient(ctx context.Context, cfg RedisConfig) (*redis.Client, error) {
	if cfg.Addr == "" {
		return nil, errors.New("redis.addr: required")
	}
	opts := &redis.Options{
		Addr:         cfg.Addr,
		Password:     cfg.Password,
		DB:           cfg.DB,
		DialTimeout:  redisDialTimeout,
		ReadTimeout:  redisIOTimeout,
		WriteTimeout: redisIOTimeout,
	}
	if cfg.TLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	client := redis.NewClient(opts)
	pingCtx, cancel := context.WithTimeout(ctx, redisPingTimeout)
	defer cancel()
	if err := client.Ping(pingCtx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redis ping %s: %w", cfg.Addr, err)
	}
	return client, nil
}

// tokenKeyHash returns the hex digest of sha256(token) (session keys never store
// the raw cookie token).
func tokenKeyHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// keyHash digests any authentication key (limiter keys contain IP/username
// hashes, etc., avoiding direct exposure).
func keyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func sessionKeyPrefix() string { return sessionPrefix }

func userIndex(uid uint64) string { return fmt.Sprintf("%suser:%d", sessionPrefix, uid) }

func revokedKey(uid uint64) string {
	return fmt.Sprintf("%srevoked:%d", sessionPrefix, uid)
}

// redisSessionValue is the session value stored in Redis (times in Unix
// milliseconds so Lua comparisons and index scores agree).
type redisSessionValue struct {
	UserID    uint64 `json:"uid"`
	Username  string `json:"u"`
	Method    string `json:"m"`
	CreatedAt int64  `json:"cat"`
	LastSeen  int64  `json:"ls"`
	ExpiresAt int64  `json:"exp"`
}

func toRedisValue(s Session) redisSessionValue {
	return redisSessionValue{
		UserID:    s.UserID,
		Username:  s.Username,
		Method:    s.Method,
		CreatedAt: s.CreatedAt.UnixMilli(),
		LastSeen:  s.LastSeen.UnixMilli(),
		ExpiresAt: s.ExpiresAt.UnixMilli(),
	}
}

func (v redisSessionValue) session() Session {
	return Session{
		UserID:    v.UserID,
		Username:  v.Username,
		Method:    v.Method,
		CreatedAt: time.UnixMilli(v.CreatedAt),
		LastSeen:  time.UnixMilli(v.LastSeen),
		ExpiresAt: time.UnixMilli(v.ExpiresAt),
	}
}

// RedisSessionStore is a multi-instance shared session implementation.
//
// Key structure:
//   - tp:sess:<sha256(token)>         session JSON (PX=absolute TTL)
//   - tp:sess:user:<uid>              ZSET member=sha256(token), score=created_at
//   - tp:sess:revoked:<uid>           timestamp of the most recent full revocation
//     (UnixNano text, PX=absolute TTL+1h); Create compares authAt inside Lua to
//     reject revocation races
//
// Index key TTLs only extend, never shorten: when writing an index, PEXPIRE is
// applied only if the new TTL is greater than the current PTTL (or the index has
// no TTL), so short-lived session rotation cannot expire the index of a
// long-lived session early.
//
// The 5-sessions-per-user cap is enforced atomically by Create's Lua script:
// after ZADD, if over the cap, the oldest members by created_at/member order are
// evicted and their session keys and indexes deleted (never the session just
// created).
type RedisSessionStore struct {
	client *redis.Client
	owns   bool
}

// NewRedisSessionStore uses a caller-provided client (lifecycle managed by the caller).
func NewRedisSessionStore(client *redis.Client) *RedisSessionStore {
	return &RedisSessionStore{client: client}
}

// NewRedisSessionStoreFromConfig creates a standalone client (closed on Close).
func NewRedisSessionStoreFromConfig(ctx context.Context, cfg RedisConfig) (*RedisSessionStore, error) {
	client, err := NewRedisClient(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &RedisSessionStore{client: client, owns: true}, nil
}

func (r *RedisSessionStore) Create(ctx context.Context, token string, sess Session, authAt time.Time, maxPerUser int) error {
	ttl := time.Until(sess.ExpiresAt)
	if ttl <= 0 {
		return errors.New("sharedstate: session already expired")
	}
	raw, err := json.Marshal(toRedisValue(sess))
	if err != nil {
		return err
	}
	h := tokenKeyHash(token)
	indexTTL := ttl + sessionIndexSlack
	created, err := createSessionScript.Run(ctx, r.client,
		[]string{sessionPrefix + h, userIndex(sess.UserID), revokedKey(sess.UserID)},
		h, sess.CreatedAt.UnixMilli(), maxPerUser, raw, ttl.Milliseconds(), indexTTL.Milliseconds(),
		sessionKeyPrefix(), authAt.UnixNano()).Int64()
	if err != nil {
		return err
	}
	if created != 1 {
		return ErrSessionRevoked
	}
	return nil
}

func (r *RedisSessionStore) Get(ctx context.Context, token string, now time.Time) (Session, bool, error) {
	h := tokenKeyHash(token)
	raw, err := r.client.Get(ctx, sessionPrefix+h).Bytes()
	if errors.Is(err, redis.Nil) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, err
	}
	var v redisSessionValue
	if err := json.Unmarshal(raw, &v); err != nil {
		// Corrupt value: delete and clean up the index, treating it as absent.
		_ = r.delIndexed(ctx, h, 0)
		return Session{}, false, nil
	}
	s := v.session()
	if now.After(s.ExpiresAt) || now.Sub(s.LastSeen) > SessionIdleTTL {
		if err := r.delIndexed(ctx, h, v.UserID); err != nil {
			return Session{}, false, err
		}
		return Session{}, false, nil
	}
	return s, true, nil
}

func (r *RedisSessionStore) Touch(ctx context.Context, token string, at time.Time) error {
	h := tokenKeyHash(token)
	return touchSessionScript.Run(ctx, r.client,
		[]string{sessionPrefix + h},
		at.UnixMilli(), sessionTouchInterval.Milliseconds()).Err()
}

func (r *RedisSessionStore) Delete(ctx context.Context, token string) error {
	h := tokenKeyHash(token)
	return deleteSessionScript.Run(ctx, r.client,
		[]string{sessionPrefix + h}, sessionKeyPrefix(), h).Err()
}

func (r *RedisSessionStore) DeleteByUser(ctx context.Context, userID uint64, exceptToken string) error {
	// Write the revocation timestamp before enumerating and deleting: this orders
	// against Create's Lua check — logins started after the revocation (with an
	// earlier authAt) are rejected; sessions written before it are removed by the
	// subsequent enumeration.
	if err := r.revokeUsers(ctx, userID); err != nil {
		return err
	}
	hashes, err := r.client.ZRange(ctx, userIndex(userID), 0, -1).Result()
	if err != nil {
		return err
	}
	except := ""
	if exceptToken != "" {
		except = tokenKeyHash(exceptToken)
	}
	for _, h := range hashes {
		if h == except {
			continue
		}
		v, ok, lerr := r.loadHash(ctx, h)
		if lerr != nil {
			return lerr
		}
		if !ok {
			// Natural expiry of the key left the index member behind: clean it up.
			if err := r.client.ZRem(ctx, userIndex(userID), h).Err(); err != nil {
				return err
			}
			continue
		}
		if err := r.delIndexed(ctx, h, v.UserID); err != nil {
			return err
		}
	}
	return nil
}

// revokeUsers records the user's revocation timestamp (UnixNano, TTL=absolute
// TTL+1h). A newer timestamp overwrites the old value and resets the TTL; the
// caller must run this before enumerating the user's sessions.
func (r *RedisSessionStore) revokeUsers(ctx context.Context, userID uint64) error {
	return r.client.Set(ctx, revokedKey(userID), time.Now().UnixNano(), revocationTTL).Err()
}

func (r *RedisSessionStore) Close(ctx context.Context) error {
	if r.owns {
		return r.client.Close()
	}
	return nil
}

// Client exposes the underlying client (the same connection is reused for
// rate limiting/locks; ownership is not transferred).
func (r *RedisSessionStore) Client() *redis.Client { return r.client }

func (r *RedisSessionStore) loadHash(ctx context.Context, h string) (redisSessionValue, bool, error) {
	raw, err := r.client.Get(ctx, sessionPrefix+h).Bytes()
	if errors.Is(err, redis.Nil) {
		return redisSessionValue{}, false, nil
	}
	if err != nil {
		return redisSessionValue{}, false, err
	}
	var v redisSessionValue
	if err := json.Unmarshal(raw, &v); err != nil {
		return redisSessionValue{}, false, nil
	}
	return v, true, nil
}

func (r *RedisSessionStore) delIndexed(ctx context.Context, h string, uid uint64) error {
	return deleteIndicesScript.Run(ctx, r.client,
		[]string{sessionPrefix + h},
		h, uid, sessionKeyPrefix()).Err()
}

var createSessionScript = redis.NewScript(`
-- Revocation race: reject issuance when the authAt carried by Create (credential
-- verification start, UnixNano) is not later than the latest full revocation; the
-- script runs atomically and returns before any write, leaving no keys or indexes.
local rv = redis.call('GET', KEYS[3])
if rv and tonumber(rv) >= tonumber(ARGV[8]) then
  return 0
end
-- Index TTL is only extended, never shortened: a short-lived session (for example,
-- one rotated close to expiry) must not expire a long-lived session's user index
-- early, or DeleteByUser would miss deletions.
local function extendIndexTTL(key, ttl)
  local p = redis.call('PTTL', key)
  if p < 0 or p < ttl then
    redis.call('PEXPIRE', key, ttl)
  end
end
redis.call('SET', KEYS[1], ARGV[4], 'PX', ARGV[5])
redis.call('ZADD', KEYS[2], ARGV[2], ARGV[1])
extendIndexTTL(KEYS[2], tonumber(ARGV[6]))
local max = tonumber(ARGV[3])
if max > 0 then
  local n = redis.call('ZCARD', KEYS[2])
  if n > max then
    local need = n - max
    local evicted = redis.call('ZRANGE', KEYS[2], 0, need - 1)
    -- Sessions created in the same millisecond are ordered by member in the ZSET,
    -- so the newly written session may sort first; fetch one extra and filter by
    -- member to guarantee the session from the current Create is never evicted.
    local containsNew = false
    for _, h in ipairs(evicted) do
      if h == ARGV[1] then containsNew = true end
    end
    if containsNew then
      evicted = redis.call('ZRANGE', KEYS[2], 0, need)
    end
    local removed = 0
    for _, h in ipairs(evicted) do
      if removed >= need then break end
      if h ~= ARGV[1] then
        removed = removed + 1
        local skey = ARGV[7] .. h
        local val = redis.call('GET', skey)
        if val then
          local ok, ev = pcall(cjson.decode, val)
          if ok and ev then
            redis.call('ZREM', ARGV[7] .. 'user:' .. tostring(ev.uid), h)
          end
          redis.call('DEL', skey)
        end
        redis.call('ZREM', KEYS[2], h)
      end
    end
  end
end
return 1
`)

var touchSessionScript = redis.NewScript(`
local v = redis.call('GET', KEYS[1])
if not v then return 0 end
local ok, obj = pcall(cjson.decode, v)
if not ok then return 0 end
local at = tonumber(ARGV[1])
if at - tonumber(obj.ls) < tonumber(ARGV[2]) then return 0 end
obj.ls = at
redis.call('SET', KEYS[1], cjson.encode(obj), 'KEEPTTL')
return 1
`)

var deleteSessionScript = redis.NewScript(`
local v = redis.call('GET', KEYS[1])
if not v then return 0 end
local ok, obj = pcall(cjson.decode, v)
if ok and obj then
  redis.call('ZREM', ARGV[1] .. 'user:' .. tostring(obj.uid), ARGV[2])
end
redis.call('DEL', KEYS[1])
return 1
`)

var deleteIndicesScript = redis.NewScript(`
redis.call('DEL', KEYS[1])
redis.call('ZREM', ARGV[3] .. 'user:' .. tostring(ARGV[2]), ARGV[1])
return 1
`)

var rateWindowScript = redis.NewScript(`
local c = redis.call('INCR', KEYS[1])
if c == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return c
`)

var recordFailureScript = redis.NewScript(`
redis.call('HINCRBY', KEYS[1], 'count', 1)
redis.call('HSET', KEYS[1], 'last', ARGV[1])
redis.call('PEXPIRE', KEYS[1], ARGV[2])
return 1
`)

// RedisLimiter is the shared rate-limiting/login-failure implementation. Keys are
// tp:auth:rl:<sha256(key)> (fixed-window counter) and
// tp:auth:fail:<sha256(key)> (hash: count/last, TTL=15m).
type RedisLimiter struct {
	client *redis.Client
}

// NewRedisLimiter shares an existing client.
func NewRedisLimiter(client *redis.Client) *RedisLimiter { return &RedisLimiter{client: client} }

func (r *RedisLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	n, err := rateWindowScript.Run(ctx, r.client,
		[]string{redisLimiterPrefix + "rl:" + keyHash(key)}, window.Milliseconds()).Int64()
	if err != nil {
		return false, err
	}
	return n <= int64(limit), nil
}

func (r *RedisLimiter) failureKey(key string) string {
	return redisLimiterPrefix + "fail:" + keyHash(key)
}

func (r *RedisLimiter) RecordFailure(ctx context.Context, key string) error {
	return recordFailureScript.Run(ctx, r.client,
		[]string{r.failureKey(key)}, time.Now().UnixMilli(), FailureWindow.Milliseconds()).Err()
}

func (r *RedisLimiter) failureState(ctx context.Context, key string) (int64, time.Time, bool, error) {
	vals, err := r.client.HMGet(ctx, r.failureKey(key), "count", "last").Result()
	if err != nil {
		return 0, time.Time{}, false, err
	}
	if len(vals) != 2 || vals[0] == nil || vals[1] == nil {
		return 0, time.Time{}, false, nil
	}
	count, ok1 := toInt64(vals[0])
	lastMs, ok2 := toInt64(vals[1])
	if !ok1 || !ok2 {
		return 0, time.Time{}, false, nil
	}
	return count, time.UnixMilli(lastMs), true, nil
}

func (r *RedisLimiter) FailureDelay(ctx context.Context, ip string) (time.Duration, error) {
	count, last, ok, err := r.failureState(ctx, "ip:"+ip)
	if err != nil || !ok {
		return 0, err
	}
	if time.Since(last) > FailureWindow {
		return 0, nil
	}
	return failureDelayFor(int(count)), nil
}

func (r *RedisLimiter) UserLocked(ctx context.Context, userID uint64) (bool, error) {
	count, last, ok, err := r.failureState(ctx, fmt.Sprintf("user:%d", userID))
	if err != nil || !ok {
		return false, err
	}
	return count >= MaxUserFails && time.Since(last) <= FailureWindow, nil
}

func (r *RedisLimiter) ResetFailures(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	redisKeys := make([]string, 0, len(keys))
	for _, k := range keys {
		redisKeys = append(redisKeys, r.failureKey(k))
	}
	return r.client.Del(ctx, redisKeys...).Err()
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case string:
		var out int64
		if _, err := fmt.Sscan(n, &out); err != nil {
			return 0, false
		}
		return out, true
	case []byte:
		var out int64
		if _, err := fmt.Sscan(string(n), &out); err != nil {
			return 0, false
		}
		return out, true
	default:
		return 0, false
	}
}

// RedisLock is a SET NX PX cross-instance mutex (for background task mutexes).
type RedisLock struct {
	client *redis.Client
	key    string
	token  string
	ttl    time.Duration
}

// NewRedisLock creates a lock; key gets the tp:lock: prefix.
func NewRedisLock(client *redis.Client, name string, ttl time.Duration) (*RedisLock, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("redis lock token: %w", err)
	}
	return &RedisLock{
		client: client,
		key:    cleanupLockPrefix + name,
		token:  hex.EncodeToString(b),
		ttl:    ttl,
	}, nil
}

// TryLock attempts to acquire the lock (SET NX PX).
func (l *RedisLock) TryLock(ctx context.Context) (bool, error) {
	return l.client.SetNX(ctx, l.key, l.token, l.ttl).Result()
}

var unlockScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`)

// Unlock releases only a lock this instance holds (compares the token, then deletes).
func (l *RedisLock) Unlock(ctx context.Context) error {
	return unlockScript.Run(ctx, l.client, []string{l.key}, l.token).Err()
}
