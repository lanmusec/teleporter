package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/njarr/overlink/internal/registry/store"
)

const (
	sessionCookieName = "olreg_session"
	sessionTTL        = 12 * time.Hour
	loginDelayStep    = 250 * time.Millisecond
	maxLoginDelay     = 3 * time.Second
	failureWindow     = 15 * time.Minute
)

// AuthConfig 管理面认证配置。Password 与 PasswordHash 均为空时认证关闭。
type AuthConfig struct {
	User         string // 默认 admin
	Password     string // 明文（开发用）
	PasswordHash string // bcrypt（推荐）
	CookieSecure bool   // nginx TLS 之后开启
}

type authState struct {
	enabled    bool
	user       string
	configHash []byte // 配置文件中的初始密码 hash（可为空）
	secure     bool
	log        *slog.Logger
	store      store.Store // 运行时修改的密码持久化于此（优先于 config）

	mu       sync.Mutex
	sessions map[string]session       // token → 会话（多用户预留：记录操作者身份）
	failures map[string]*loginFailure // 客户端 IP → 失败计数
}

// session 是内存会话记录；未来多用户/角色/租户作用域在 users 表后挂，
// 会话仅需扩展字段，接口不变。
type session struct {
	user    string
	expires time.Time
}

type loginFailure struct {
	count int
	last  time.Time
}

// ctxKey 是请求上下文中操作者身份（用户名）的键。
type ctxKey struct{}

// userOf 返回当前请求的操作者用户名（认证关闭或未建立会话时为空）。
func userOf(r *http.Request) string {
	if v, ok := r.Context().Value(ctxKey{}).(string); ok {
		return v
	}
	return ""
}

func newAuthState(cfg AuthConfig, st store.Store, log *slog.Logger) (*authState, error) {
	a := &authState{
		user:     cfg.User,
		secure:   cfg.CookieSecure,
		log:      log,
		store:    st,
		sessions: make(map[string]session),
		failures: make(map[string]*loginFailure),
	}
	if a.user == "" {
		a.user = "admin"
	}
	switch {
	case cfg.PasswordHash != "":
		if _, err := bcrypt.Cost([]byte(cfg.PasswordHash)); err != nil {
			return nil, fmt.Errorf("admin_password_hash: %w", err)
		}
		a.configHash = []byte(cfg.PasswordHash)
	case cfg.Password != "":
		h, err := bcrypt.GenerateFromPassword([]byte(cfg.Password), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("admin_password: %w", err)
		}
		a.configHash = h
	}
	// 运行时修改过的密码（中心存储）优先，并可独立启用认证。
	if st != nil {
		dbHash, err := st.GetAdminPasswordHash(context.Background())
		if err != nil {
			return nil, fmt.Errorf("load admin password: %w", err)
		}
		if dbHash != "" {
			if _, err := bcrypt.Cost([]byte(dbHash)); err != nil {
				log.Error("stored admin password hash invalid; ignored", "err", err)
			} else {
				a.enabled = true
			}
		}
	}
	if a.configHash != nil {
		a.enabled = true
	}
	return a, nil
}

// effectiveHash 取当前生效密码 hash：中心存储（运行时修改）优先，否则配置初始值。
func (a *authState) effectiveHash(ctx context.Context) ([]byte, error) {
	if a.store != nil {
		h, err := a.store.GetAdminPasswordHash(ctx)
		if err != nil {
			return nil, err
		}
		if h != "" {
			if _, err := bcrypt.Cost([]byte(h)); err != nil {
				a.log.Error("stored admin password hash invalid; fallback to config", "err", err)
			} else {
				return []byte(h), nil
			}
		}
	}
	return a.configHash, nil
}

// wrap 保护全部 /v1/*：仅 GET /v1/healthz 与 POST /v1/login 豁免。
// 认证开启时把会话身份放入请求上下文（操作日志据此记录 user）。
func (a *authState) wrap(next http.Handler) http.Handler {
	if !a.enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/healthz", "/v1/login":
			next.ServeHTTP(w, r)
		default:
			user, ok := a.validSession(r)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, user)))
		}
	})
}

func (a *authState) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	ip := clientIP(r)
	if delay := a.failureDelay(ip); delay > 0 {
		time.Sleep(delay)
	}
	hash, herr := a.effectiveHash(r.Context())
	if herr != nil {
		a.log.Error("load admin password", "err", herr)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
		return
	}
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(a.user)) == 1
	passErr := bcrypt.CompareHashAndPassword(hash, []byte(req.Password))
	if !userOK || passErr != nil {
		a.recordFailure(ip)
		a.log.Warn("admin login failed", "user", req.Username, "ip", ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	token, err := newSessionToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session token generation failed"})
		return
	}
	a.mu.Lock()
	a.sweepLocked()
	a.sessions[token] = session{user: a.user, expires: time.Now().Add(sessionTTL)}
	a.mu.Unlock()
	a.resetFailures(ip)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.secure,
		MaxAge:   int(sessionTTL / time.Second),
	})
	a.log.Info("admin login ok", "user", a.user, "ip", ip)
	writeJSON(w, http.StatusOK, map[string]string{"user": a.user})
}

func (a *authState) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		a.mu.Lock()
		if sess, ok := a.sessions[c.Value]; ok {
			a.log.Info("admin logout", "user", sess.user)
		}
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.secure,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleChangePassword 修改管理员密码：校验旧密码 → bcrypt 新 hash 持久化到
// 中心存储（优先于配置）→ 轮换全部会话（当前会话换发新 Cookie）。
func (a *authState) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if !a.enabled || a.store == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "认证未开启：请先在配置中设置 admin_password_hash"})
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if len(req.NewPassword) < 8 || len(req.NewPassword) > 72 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new_password: 长度需在 8–72 字节"})
		return
	}
	cur, err := a.effectiveHash(r.Context())
	if err != nil {
		a.log.Error("load admin password", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
		return
	}
	if cur == nil || bcrypt.CompareHashAndPassword(cur, []byte(req.OldPassword)) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "旧密码不正确"})
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "密码处理失败"})
		return
	}
	if err := a.store.SetAdminPasswordHash(r.Context(), string(newHash)); err != nil {
		a.log.Error("store admin password", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
		return
	}
	token, err := newSessionToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session token generation failed"})
		return
	}
	a.mu.Lock()
	for k := range a.sessions {
		delete(a.sessions, k) // 轮换：其它会话全部失效
	}
	a.sessions[token] = session{user: a.user, expires: time.Now().Add(sessionTTL)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.secure,
		MaxAge:   int(sessionTTL / time.Second),
	})
	a.log.Info("admin password changed; all sessions rotated", "user", a.user)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// validSession 校验会话并返回操作者身份（多用户预留：会话即携带用户）。
func (a *authState) validSession(r *http.Request) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	sess, ok := a.sessions[c.Value]
	if !ok {
		return "", false
	}
	if time.Now().After(sess.expires) {
		delete(a.sessions, c.Value)
		return "", false
	}
	return sess.user, true
}

func (a *authState) failureDelay(ip string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.failures[ip]
	if !ok || time.Since(f.last) > failureWindow {
		return 0
	}
	d := time.Duration(f.count) * loginDelayStep
	if d > maxLoginDelay {
		d = maxLoginDelay
	}
	return d
}

func (a *authState) recordFailure(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.failures[ip]
	if !ok || time.Since(f.last) > failureWindow {
		a.failures[ip] = &loginFailure{count: 1, last: time.Now()}
		return
	}
	f.count++
	f.last = time.Now()
}

func (a *authState) resetFailures(ip string) {
	a.mu.Lock()
	delete(a.failures, ip)
	a.mu.Unlock()
}

// sweepLocked 清理过期会话与过期失败记录（惰性，登录时顺带执行）。
func (a *authState) sweepLocked() {
	now := time.Now()
	for t, sess := range a.sessions {
		if now.After(sess.expires) {
			delete(a.sessions, t)
		}
	}
	for ip, f := range a.failures {
		if now.Sub(f.last) > failureWindow {
			delete(a.failures, ip)
		}
	}
}

func newSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// clientIP 取客户端真实 IP：olreg 仅经 nginx/本机可达（http_listen 绑回环），
// 因此信任 X-Forwarded-For 首值。
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			xff = xff[:i]
		}
		if ip := strings.TrimSpace(xff); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
