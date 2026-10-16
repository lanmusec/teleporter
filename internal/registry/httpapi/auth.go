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
	enabled bool
	user    string
	hash    []byte
	secure  bool
	log     *slog.Logger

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

func newAuthState(cfg AuthConfig, log *slog.Logger) (*authState, error) {
	a := &authState{
		user:     cfg.User,
		secure:   cfg.CookieSecure,
		log:      log,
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
		a.hash = []byte(cfg.PasswordHash)
		a.enabled = true
	case cfg.Password != "":
		h, err := bcrypt.GenerateFromPassword([]byte(cfg.Password), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("admin_password: %w", err)
		}
		a.hash = h
		a.enabled = true
	}
	return a, nil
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
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(a.user)) == 1
	passErr := bcrypt.CompareHashAndPassword(a.hash, []byte(req.Password))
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
