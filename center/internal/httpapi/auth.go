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

	// Sessions: idle 30m (refreshed per request) / absolute 12h / 5 concurrent per user (oldest evicted).
	// Actual storage is handled by the sharedstate.SessionStore backend
	// (memory/redis); idle determination and TTL semantics are enforced by the storage layer.
	sessionAbsoluteTTL = sharedstate.SessionAbsoluteTTL
	maxSessionsPerUser = 5
)

// dummyPasswordHash makes unknown accounts still run one bcrypt, narrowing the login timing side channel.
const dummyPasswordHash = "$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5B0G1s5Q1j5o5W5n5J5T5Y5Z5Y5Z5"

// AuthConfig is the management-plane authentication configuration. Authentication is always enabled; the users table is authoritative for logins.
type AuthConfig struct {
	CookieSecure bool // enable when behind nginx TLS

	// Limiter is optional: the login rate-limit/lockout instance shared with the client libp2p protocol.
	Limiter sharedstate.Limiter

	// SessionBackend is the session/rate-limit backend: memory (default,
	// single-instance) or redis (HA, shared across instances). When the redis
	// backend is unavailable, authentication fails closed (503).
	SessionBackend string
	Redis          sharedstate.RedisConfig
}

// Session backend names.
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

// session is a session record (a sharedstate.Session alias). The user role and
// disabled state are not stored in the session: they are read from the users
// table on every request.
type session = sharedstate.Session

// sessionInfo is the information the auth middleware places in the request context.
type sessionInfo struct {
	Token   string
	Session session
	User    store.User
}

type ctxKey struct{}

// sessionFrom returns the current request's session info (ok=false when unauthenticated).
func sessionFrom(r *http.Request) (sessionInfo, bool) {
	si, ok := r.Context().Value(ctxKey{}).(sessionInfo)
	return si, ok
}

// userOf returns the current request's actor username (empty when unauthenticated).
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

// isPublicPath reports whether a path requires no session: healthz + local login + idempotent logout.
func isPublicPath(p string) bool {
	switch p {
	case "/v1/healthz", "/v1/logout", "/v1/auth/local/login":
		return true
	}
	return false
}

// allowedWhileRestricted defines the paths a must_change_password session may access.
func allowedWhileRestricted(path string) bool {
	switch path {
	case "/v1/logout", "/v1/auth/me", "/v1/auth/password":
		return true
	}
	return false
}

// wrap protects all non-public paths: accepts only Cookie sessions (no
// Bearer/API Token), reads the user role and state on every request, and
// enforces the must-change-password restriction.
func (a *authState) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		public := isPublicPath(path)

		// A missing Origin/Referer is allowed only for public endpoints without a
		// session (CLI/tests); once a request carries a session Cookie, writes must
		// be same-origin.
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

// sameOrigin performs same-origin validation for write requests. With
// requireOrigin=true (protected endpoints or public endpoints carrying a session
// Cookie), a request lacking both Origin and Referer is rejected, preventing
// cross-site forms/scripts from making writes with the Cookie; public auth
// endpoints without a session (CLI/tests) may omit them. Only hostnames are
// compared: reverse proxies commonly set `proxy_set_header Host $host` (omitting
// the port) while browser Origins include it; different ports on the same host
// do not constitute a cross-site request.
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

// requestHostname strips the port/IPv6 brackets from the Host header.
func requestHostname(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// —— Sessions ——

// issueSession issues a session. authAt is when credential verification began
// (captured before password verification); the session store uses it to reject
// races between login and password reset/disable revocation.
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

// issueSessionFailed maps session issuance errors uniformly: revocation races
// are treated as authentication failures; other storage failures return 503
// fail-closed.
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

// rotateSession deletes the old token and reissues the session under a new token (keeping the absolute expiry).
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

// revokeSessionBestEffort cleans up sessions already judged invalid: storage failures are only logged.
func (a *authState) revokeSessionBestEffort(ctx context.Context, token string) {
	if err := a.revokeSession(ctx, token); err != nil {
		a.log.Warn("revoke invalid session", "err", err)
	}
}

// revokeUserSessions revokes all of the user's sessions; a non-empty exceptToken keeps that session.
func (a *authState) revokeUserSessions(ctx context.Context, userID uint64, exceptToken string) error {
	return a.sessions.DeleteByUser(ctx, userID, exceptToken)
}

// sessionClose closes the session backend (Redis client); normally reclaimed on process exit.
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

// —— Login protection / rate limiting (memory or shared Redis) ——

// storageUnavailable is the fail-closed response for backend failures.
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

// —— Views ——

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

// authPayload builds the login/me response: a single-tenant deployment has only global users, with no team switching.
func authPayload(u store.User) map[string]any {
	return map[string]any{"user": authUserViewOf(u)}
}

// requireAdmin requires a system administrator; non-admins get 403 forbidden.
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

// —— Public auth endpoints ——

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
		// Run one bcrypt even for unknown accounts, narrowing the timing side channel.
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
	// authAt is captured before password verification: if a full revocation
	// (password reset/disable, etc.) happens during verification, Create rejects
	// it because authAt predates the revocation, so an old-password login cannot
	// resurrect a session.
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

// —— Authenticated endpoints ——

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
	// Self-service password change: revoke other sessions and reissue the current session with a new token.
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

// —— Input normalization ——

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

// clientIP returns the real client IP: tcenter is reachable only through
// nginx/the local host (http_listen binds loopback). nginx overwrites the header
// with `X-Forwarded-For $remote_addr` (no append); if multiple values still
// arrive behind multi-level proxies, the rightmost one (appended by the last
// trusted proxy) is used — entries to its left can be forged by clients and must
// not be used for trust decisions or rate-limit keys. The rightmost value must be
// a valid IP (net.ParseIP), otherwise the header is untrusted and RemoteAddr is
// used. When absent, RemoteAddr is likewise used.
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
