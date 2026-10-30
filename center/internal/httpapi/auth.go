package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/sharedstate"
	"github.com/lanmusec/teleporter/center/internal/store"
)

const (
	sessionCookieName = "tcenter_session"

	// 会话：空闲 30m（请求刷新）/ 绝对 12h / 单用户并发 5（淘汰最旧）。
	// 实际存储由 sharedstate.SessionStore 后端负责（memory/redis），空闲判定
	// 与 TTL 语义由存储层执行。
	sessionAbsoluteTTL = sharedstate.SessionAbsoluteTTL
	maxSessionsPerUser = 5
)

// dummyPasswordHash 用于未知账号时仍执行一次 bcrypt，收敛登录时间侧信道。
const dummyPasswordHash = "$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5B0G1s5Q1j5o5W5n5J5T5Y5Z5Y5Z5"

// AuthConfig 是管理面认证配置。认证始终开启；登录以 users 表为准。
type AuthConfig struct {
	CookieSecure bool // 置于 nginx TLS 之后时开启

	// Limiter 可选：与客户端 libp2p 协议共享的登录限流/锁定实例。
	Limiter sharedstate.Limiter

	// SessionBackend 是会话/限流后端：memory（默认，单实例）或 redis（HA，
	// 多实例共享）。redis 后端不可用时认证 fail-closed（503）。
	SessionBackend string
	Redis          sharedstate.RedisConfig
}

// 会话后端名称。
const (
	SessionBackendMemory = "memory"
	SessionBackendRedis  = "redis"
)

type authState struct {
	secure        bool
	log           *slog.Logger
	store         store.Store
	sessions      sharedstate.SessionStore
	limiter       sharedstate.Limiter
	inviteLimiter *gatewayInviteRateLimiter
}

// session 是会话记录（sharedstate.Session 别名）。用户角色/禁用状态不写入
// 会话：每个请求从 users 表实时读取。
type session = sharedstate.Session

// sessionInfo 是认证中间件放入请求上下文的信息。
type sessionInfo struct {
	Token   string
	Session session
	User    store.User
}

type ctxKey struct{}

// sessionFrom 返回当前请求的会话信息（未认证时 ok=false）。
func sessionFrom(r *http.Request) (sessionInfo, bool) {
	si, ok := r.Context().Value(ctxKey{}).(sessionInfo)
	return si, ok
}

// userOf 返回当前请求的操作者用户名（未认证时为空）。
func userOf(r *http.Request) string {
	if si, ok := sessionFrom(r); ok {
		return si.User.Username
	}
	return ""
}

func newAuthState(cfg AuthConfig, st store.Store, log *slog.Logger) (*authState, error) {
	if st == nil {
		return nil, errors.New("httpapi: store required")
	}
	a := &authState{
		secure:        cfg.CookieSecure,
		log:           log,
		store:         st,
		inviteLimiter: newGatewayInviteRateLimiter(),
	}
	switch strings.TrimSpace(cfg.SessionBackend) {
	case "", SessionBackendMemory:
		a.sessions = sharedstate.NewMemorySessionStore()
		if cfg.Limiter != nil {
			a.limiter = cfg.Limiter
		} else {
			a.limiter = sharedstate.NewMemoryLimiter()
		}
	case SessionBackendRedis:
		if cfg.Redis.Addr == "" {
			return nil, errors.New("redis.addr: required when session_backend=redis")
		}
		rs, err := sharedstate.NewRedisSessionStoreFromConfig(context.Background(), cfg.Redis)
		if err != nil {
			return nil, err
		}
		a.sessions = rs
		if cfg.Limiter != nil {
			a.limiter = cfg.Limiter
		} else {
			a.limiter = sharedstate.NewRedisLimiter(rs.Client())
		}
	default:
		return nil, fmt.Errorf("session_backend: must be %q or %q", SessionBackendMemory, SessionBackendRedis)
	}
	return a, nil
}

// isPublicPath 报告路径是否无需会话：healthz + 本地登录 + 幂等登出。
func isPublicPath(p string) bool {
	switch p {
	case "/v1/healthz", "/v1/logout", "/v1/auth/local/login":
		return true
	}
	return false
}

// allowedWhileRestricted 定义 must_change_password 会话可访问的路径。
func allowedWhileRestricted(path string) bool {
	switch path {
	case "/v1/logout", "/v1/auth/me", "/v1/auth/password":
		return true
	}
	return false
}

// wrap 保护全部非公开路径：只接受 Cookie 会话（无 Bearer/API Token），每个
// 请求实时读取用户角色与状态，并执行必须改密限制。
func (a *authState) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		public := isPublicPath(path)

		// 缺省 Origin/Referer 只允许用于无需会话的公开端点（CLI/测试）；
		// 一旦请求携带会话 Cookie，写操作必须是同源。
		cookieAuth := false
		if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
			cookieAuth = true
		}
		if !sameOrigin(r, !public || cookieAuth) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_mismatch"})
			return
		}
		if public {
			next.ServeHTTP(w, r)
			return
		}
		token, sess, ok, err := a.loadSession(r)
		if err != nil {
			a.storageUnavailable(w, err)
			return
		}
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		ctx := r.Context()
		user, err := a.store.GetUserByID(ctx, sess.UserID)
		if err != nil || user.Disabled {
			a.revokeSessionBestEffort(ctx, token)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if user.MustChangePassword && !allowedWhileRestricted(path) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "password_change_required",
				"message": "password change required before continuing",
			})
			return
		}
		si := sessionInfo{Token: token, Session: sess, User: user}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, ctxKey{}, si)))
	})
}

// sameOrigin 对写请求做同源校验。requireOrigin=true（受保护端点或携带会话
// Cookie 的公开端点）时，Origin/Referer 二者皆缺省即拒绝，防止跨站表单/脚本
// 借 Cookie 发起写操作；无会话的公开认证端点（CLI/测试）允许缺省。
// 只比较主机名：反向代理常用 `proxy_set_header Host $host`（省略端口），
// 而浏览器 Origin 含端口；同主机的不同端口不构成跨站请求。
func sameOrigin(r *http.Request, requireOrigin bool) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return !requireOrigin
	}
	u, err := url.Parse(src)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Hostname(), requestHostname(r.Host))
}

// requestHostname 去掉 Host 头中的端口/IPv6 方括号。
func requestHostname(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// —— 会话 ——

// issueSession 签发会话。authAt 是凭据验证开始时刻（密码校验之前捕获），
// 会话存储用它拒绝"登录与密码重置/禁用撤销并发"的竞态。
func (a *authState) issueSession(ctx context.Context, w http.ResponseWriter, user store.User, method string, authAt time.Time) (string, error) {
	token, err := newSessionToken()
	if err != nil {
		return "", err
	}
	now := time.Now()
	err = a.sessions.Create(ctx, token, session{
		UserID:    user.ID,
		Username:  user.Username,
		Method:    method,
		CreatedAt: now,
		LastSeen:  now,
		ExpiresAt: now.Add(sessionAbsoluteTTL),
	}, authAt, maxSessionsPerUser)
	if err != nil {
		return "", err
	}
	a.setCookie(w, token)
	return token, nil
}

// issueSessionFailed 统一映射会话签发错误：撤销竞态按认证失败处理；其它
// 存储故障 503 fail-closed。
func (a *authState) issueSessionFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, sharedstate.ErrSessionRevoked) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "invalid_credentials",
			"message": "credential is no longer valid; sign in again with the latest credential",
		})
		return
	}
	a.storageUnavailable(w, err)
}

// rotateSession 注销旧 token 并以新 token 重发会话（保留绝对过期时间）。
func (a *authState) rotateSession(ctx context.Context, w http.ResponseWriter, oldToken string) error {
	now := time.Now()
	old, ok, err := a.sessions.Get(ctx, oldToken, now)
	if err != nil {
		return err
	}
	if !ok {
		return store.ErrNotFound
	}
	token, err := newSessionToken()
	if err != nil {
		return err
	}
	old.LastSeen = now
	if err := a.sessions.Delete(ctx, oldToken); err != nil {
		return err
	}
	if err := a.sessions.Create(ctx, token, old, time.Now(), maxSessionsPerUser); err != nil {
		return err
	}
	a.setCookie(w, token)
	return nil
}

func (a *authState) loadSession(r *http.Request) (string, session, bool, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", session{}, false, nil
	}
	now := time.Now()
	s, ok, err := a.sessions.Get(r.Context(), c.Value, now)
	if err != nil {
		return "", session{}, false, err
	}
	if !ok {
		return "", session{}, false, nil
	}
	if err := a.sessions.Touch(r.Context(), c.Value, now); err != nil {
		return "", session{}, false, err
	}
	return c.Value, s, true, nil
}

func (a *authState) revokeSession(ctx context.Context, token string) error {
	return a.sessions.Delete(ctx, token)
}

// revokeSessionBestEffort 用于已判定无效的会话清理：存储故障只记录日志。
func (a *authState) revokeSessionBestEffort(ctx context.Context, token string) {
	if err := a.revokeSession(ctx, token); err != nil {
		a.log.Warn("revoke invalid session", "err", err)
	}
}

// revokeUserSessions 撤销用户的全部会话；exceptToken 非空时保留该会话。
func (a *authState) revokeUserSessions(ctx context.Context, userID uint64, exceptToken string) error {
	return a.sessions.DeleteByUser(ctx, userID, exceptToken)
}

// sessionClose 关闭会话后端（Redis 客户端）；正常由进程退出回收。
func (a *authState) sessionClose(ctx context.Context) error {
	return a.sessions.Close(ctx)
}

func (a *authState) setCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.secure,
		MaxAge:   int(sessionAbsoluteTTL / time.Second),
	})
}

func clearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
	})
}

// —— 登录防护 / 限流（memory 或 Redis 共享）——

// storageUnavailable 是后端故障的 fail-closed 响应。
func (a *authState) storageUnavailable(w http.ResponseWriter, err error) {
	a.log.Error("auth storage unavailable", "err", err)
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{
		"error":   "storage_unavailable",
		"message": "authentication state store is unavailable; try again later",
	})
}

func (a *authState) failureDelay(ctx context.Context, ip string) (time.Duration, error) {
	return a.limiter.FailureDelay(ctx, ip)
}

func (a *authState) recordFailure(ctx context.Context, key string) error {
	return a.limiter.RecordFailure(ctx, key)
}

func (a *authState) userLocked(ctx context.Context, userID uint64) (bool, error) {
	return a.limiter.UserLocked(ctx, userID)
}

func (a *authState) resetFailures(ctx context.Context, keys ...string) error {
	return a.limiter.ResetFailures(ctx, keys...)
}

// —— 视图 ——

type authUserView struct {
	ID                 uint64 `json:"id"`
	Username           string `json:"username"`
	Role               string `json:"role"`
	MustChangePassword bool   `json:"must_change_password"`
}

func authUserViewOf(u store.User) authUserView {
	return authUserView{
		ID:                 u.ID,
		Username:           u.Username,
		Role:               u.Role,
		MustChangePassword: u.MustChangePassword,
	}
}

// authPayload 构造登录/me 响应：单租户部署只有全局用户，无团队切换。
func authPayload(u store.User) map[string]any {
	return map[string]any{"user": authUserViewOf(u)}
}

// requireAdmin 要求系统管理员；非管理员 403 forbidden。
func requireAdmin(w http.ResponseWriter, r *http.Request) (sessionInfo, bool) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionInfo{}, false
	}
	if si.User.Role != store.UserRoleAdmin {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return sessionInfo{}, false
	}
	return si, true
}

// —— 公开认证端点 ——

func (a *authState) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	login := strings.TrimSpace(req.Username)
	ip := clientIP(r)
	delay, err := a.failureDelay(r.Context(), ip)
	if err != nil {
		a.storageUnavailable(w, err)
		return
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	generic := func(status int, code, msg string) {
		writeJSON(w, status, map[string]string{"error": code, "message": msg})
	}
	ctx := r.Context()
	recordFailure := func(key string) bool {
		if err := a.recordFailure(ctx, key); err != nil {
			a.storageUnavailable(w, err)
			return false
		}
		return true
	}
	if login == "" || req.Password == "" {
		if !recordFailure("ip:" + ip) {
			return
		}
		a.auditAccount(ctx, r, 0, login, "login.failure", "login:unknown", map[string]any{"reason": "invalid_credentials"})
		generic(http.StatusUnauthorized, "invalid_credentials", "incorrect username or password")
		return
	}
	u, err := a.store.GetUserByUsername(ctx, login)
	if err != nil {
		// 未知账号也执行一次 bcrypt，收敛时间侧信道。
		_ = bcrypt.CompareHashAndPassword([]byte(dummyPasswordHash), []byte(req.Password))
		if !recordFailure("ip:" + ip) {
			return
		}
		a.auditAccount(ctx, r, 0, login, "login.failure", "login:unknown", map[string]any{"reason": "invalid_credentials"})
		generic(http.StatusUnauthorized, "invalid_credentials", "incorrect username or password")
		return
	}
	locked, err := a.userLocked(ctx, u.ID)
	if err != nil {
		a.storageUnavailable(w, err)
		return
	}
	if locked {
		a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "locked"})
		generic(http.StatusTooManyRequests, "locked", "too many attempts; try again later")
		return
	}
	// authAt 在密码验证之前捕获：若验证期间发生密码重置/禁用等全量撤销，
	// Create 会因 authAt 早于撤销时间而拒绝，避免旧密码登录"复活"会话。
	authAt := time.Now()
	if u.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		if !recordFailure("ip:" + ip) {
			return
		}
		if !recordFailure("user:" + fmt.Sprint(u.ID)) {
			return
		}
		a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "invalid_credentials"})
		generic(http.StatusUnauthorized, "invalid_credentials", "incorrect username or password")
		return
	}
	if u.Disabled {
		a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "account_disabled"})
		generic(http.StatusUnauthorized, "account_disabled", "account is disabled; contact the system administrator")
		return
	}
	if _, err := a.issueSession(ctx, w, u, "local", authAt); err != nil {
		a.issueSessionFailed(w, err)
		return
	}
	if err := a.resetFailures(ctx, "ip:"+ip, "user:"+fmt.Sprint(u.ID)); err != nil {
		a.storageUnavailable(w, err)
		return
	}
	_ = a.store.TouchUserLogin(ctx, u.ID, time.Now())
	a.auditAccount(ctx, r, u.ID, u.Username, "login.success", "user:"+fmt.Sprint(u.ID),
		map[string]any{"method": "local"})
	a.log.Info("login ok", "user", u.Username, "ip", ip)
	writeJSON(w, http.StatusOK, authPayload(u))
}

func (a *authState) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if err := a.revokeSession(r.Context(), c.Value); err != nil {
			a.storageUnavailable(w, err)
			return
		}
	}
	clearSessionCookie(w, a.secure)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// —— 已认证端点 ——

func (a *authState) handleMe(w http.ResponseWriter, r *http.Request) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, authPayload(si.User))
}

func (a *authState) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if len(req.NewPassword) < 8 || len(req.NewPassword) > 72 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_password", "message": "new password must be 8-72 bytes"})
		return
	}
	u := si.User
	if u.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_password", "message": "old password is incorrect"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	if err := a.store.SetUserPasswordHash(r.Context(), u.ID, string(hash)); err != nil {
		a.log.Error("set password", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	if err := a.store.SetUserMustChangePassword(r.Context(), u.ID, false); err != nil {
		a.log.Error("clear must_change_password", "user_id", u.ID, "err", err)
	}
	// 自助改密：撤销其它会话，当前会话换发新 token。
	sessionErr := a.revokeUserSessions(r.Context(), u.ID, si.Token)
	if sessionErr != nil {
		a.log.Error("revoke sessions after password change", "user_id", u.ID, "err", sessionErr)
	}
	if sessionErr != nil {
		a.storageUnavailable(w, sessionErr)
		return
	}
	a.auditAccount(r.Context(), r, u.ID, u.Username, "password.change", "user:"+fmt.Sprint(u.ID), nil)
	if err := a.rotateSession(r.Context(), w, si.Token); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		a.storageUnavailable(w, err)
		return
	}
	a.log.Info("password changed", "user", u.Username)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// —— 输入归一化 ——

func validateUsername(name string) error {
	if len(name) < 3 || len(name) > 32 {
		return errors.New("username must be 3-32 characters")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return errors.New("username may contain only letters, digits, dots, underscores, and hyphens")
		}
	}
	return nil
}

func validatePassword(pw string) error {
	if len(pw) < 8 || len(pw) > 72 {
		return errors.New("password must be 8-72 bytes")
	}
	return nil
}

func newRandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newSessionToken() (string, error) {
	return newRandomToken()
}

// clientIP 取客户端真实 IP：tcenter 仅经 nginx/本机可达（http_listen 绑回环）。
// nginx 以 `X-Forwarded-For $remote_addr` 覆盖该头（不追加）；若部署在多级
// 代理后仍收到多值，取最右（最后一个受信代理追加）值——左侧条目可由客户端
// 伪造，不能用于信任判断或限流键。最右值必须是合法 IP（net.ParseIP），否则
// 视为头不可信并回退 RemoteAddr。缺失时同样回退 RemoteAddr。
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" && net.ParseIP(ip) != nil {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
