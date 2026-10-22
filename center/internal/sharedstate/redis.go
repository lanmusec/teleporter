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

// RedisConfig 是共享状态 Redis 连接配置。TLS=true 时使用系统根证书校验
// 服务端（ServerName 由地址主机名推导）；Redis 必须部署在内网/受信网络。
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

// NewRedisClient 创建并验证 Redis 连接（启动期 PING，超时 3s）。失败返回
// 错误：调用方必须拒绝启动/构造认证（fail-closed）。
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

// tokenKeyHash 返回 sha256(token) 的十六进制摘要（会话键不保存原始 Cookie
// 令牌）。
func tokenKeyHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// keyHash 对任意认证键做摘要（限流键包含 IP/用户名哈希等，避免直接暴露）。
func keyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func sessionKeyPrefix() string { return sessionPrefix }

func userIndex(uid uint64) string { return fmt.Sprintf("%suser:%d", sessionPrefix, uid) }

func revokedKey(uid uint64) string {
	return fmt.Sprintf("%srevoked:%d", sessionPrefix, uid)
}

// redisSessionValue 是 Redis 中的会话值（时间用 Unix 毫秒，便于 Lua 比较/
// 索引 score 一致）。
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

// RedisSessionStore 是多实例共享会话实现。
//
// 键结构：
//   - tp:sess:<sha256(token)>         会话 JSON（PX=绝对 TTL）
//   - tp:sess:user:<uid>              ZSET member=sha256(token), score=created_at
//   - tp:sess:revoked:<uid>           最近一次全量撤销时间（UnixNano 文本，
//     PX=绝对 TTL+1h）；Create 在 Lua 内比较 authAt，拒绝撤销竞态
//
// 索引键 TTL 只延长不缩短：写入索引时仅当新 TTL 大于现有 PTTL（或索引
// 无 TTL）才 PEXPIRE，避免短寿命会话轮换把长寿命会话的索引提前过期。
//
// 单用户 5 会话上限由 Create 的 Lua 脚本原子执行：ZADD 后若超限，按
// created_at/member 顺序淘汰最旧成员并删除其会话键与索引（不淘汰本次
// 新建会话）。
type RedisSessionStore struct {
	client *redis.Client
	owns   bool
}

// NewRedisSessionStore 使用调用方提供的客户端（生命周期由调用方管理）。
func NewRedisSessionStore(client *redis.Client) *RedisSessionStore {
	return &RedisSessionStore{client: client}
}

// NewRedisSessionStoreFromConfig 创建独立客户端（Close 时关闭）。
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
		// 损坏值：删除并从索引清理，视为不存在。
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
	// 先落撤销时间戳再枚举删除：与 Create 的 Lua 检查形成顺序保证——
	// 撤销后启动的登录（authAt 更早）被拒绝；撤销前已写入的会话在随后的
	// 枚举中删除。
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
			// 过期键的自然淘汰留下索引成员：顺手清理。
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

// revokeUsers 记录用户的撤销时间戳（UnixNano，TTL=绝对 TTL+1h）。较新的
// 时间戳覆盖旧值并重置 TTL；调用方必须在本用户的会话枚举之前执行。
func (r *RedisSessionStore) revokeUsers(ctx context.Context, userID uint64) error {
	return r.client.Set(ctx, revokedKey(userID), time.Now().UnixNano(), revocationTTL).Err()
}

func (r *RedisSessionStore) Close(ctx context.Context) error {
	if r.owns {
		return r.client.Close()
	}
	return nil
}

// Client 暴露底层客户端（同一连接复用于限流/锁；不转移所有权）。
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
-- 撤销竞态：Create 携带的 authAt（凭据验证开始，UnixNano）不晚于最近一次
-- 全量撤销时拒绝签发；脚本原子执行，且在任何写入之前返回，不会留下键/索引。
local rv = redis.call('GET', KEYS[3])
if rv and tonumber(rv) >= tonumber(ARGV[8]) then
  return 0
end
-- 索引 TTL 只延长不缩短：短寿命会话（如临近过期的会话轮换）不得把
-- 长寿命会话的 user 索引提前过期，否则 DeleteByUser 会漏删。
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
    -- 同毫秒创建时 ZSET 按 member 字典序，可能把刚写入的新会话排在最前；
    -- 多取一个并用 member 过滤，保证永不淘汰当前 Create 的会话。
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

// RedisLimiter 是共享限流/登录失败实现。键为
// tp:auth:rl:<sha256(key)>（固定窗口计数）与
// tp:auth:fail:<sha256(key)>（hash: count/last，TTL=15m）。
type RedisLimiter struct {
	client *redis.Client
}

// NewRedisLimiter 共享已有客户端。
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

// RedisLock 是 SET NX PX 的跨实例互斥锁（用于后台任务互斥）。
type RedisLock struct {
	client *redis.Client
	key    string
	token  string
	ttl    time.Duration
}

// NewRedisLock 创建锁；key 会加 tp:lock: 前缀。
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

// TryLock 尝试获取锁（SET NX PX）。
func (l *RedisLock) TryLock(ctx context.Context) (bool, error) {
	return l.client.SetNX(ctx, l.key, l.token, l.ttl).Result()
}

var unlockScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`)

// Unlock 仅释放自己持有的锁（比较 token 后删除）。
func (l *RedisLock) Unlock(ctx context.Context) error {
	return unlockScript.Run(ctx, l.client, []string{l.key}, l.token).Err()
}
