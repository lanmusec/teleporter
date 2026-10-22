package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/sharedstate"
	"github.com/lanmusec/teleporter/center/internal/store"
)

const (
	sessionCookieName = "tcenter_session"

	// 平台 step-up：无状态签名 Cookie（绑定会话 token），仅随 /v1/platform
	// 发送。HA 下各实例须共享 platform_stepup_secret 才能互相认可。
	platformStepUpCookieName = "tcenter_platform_stepup"
	platformStepUpCookiePath = "/v1/platform"
	platformStepUpVersion    = "v1"

	// 会话：空闲 30m（请求刷新）/ 绝对 12h / 单用户并发 5（淘汰最旧）。
	// 实际存储由 SessionStore 后端负责（memory/redis），语义保持一致。
	sessionIdleTTL     = sharedstate.SessionIdleTTL
	sessionAbsoluteTTL = sharedstate.SessionAbsoluteTTL
	maxSessionsPerUser = 5

	// 登录防护：IP 渐进延时 + 单用户 10 次失败/15m 锁定（memory/redis 共享）。
	loginDelayStep = sharedstate.LoginDelayStep
	maxLoginDelay  = sharedstate.MaxLoginDelay
	failureWindow  = sharedstate.FailureWindow
	maxUserFails   = sharedstate.MaxUserFails

	emailTokenTTL = 24 * time.Hour

	// 公开认证端点按 IP 的简单速率限制（独立桶；窗口内超过即 429）。
	signupRateLimit       = 5
	resendRateLimit       = 5
	forgotRateLimit       = 5
	resetRateLimit        = 10
	acceptInviteRateLimit = 10
	// OIDC：发起登录/绑定各 10 次/分钟/IP，回调 20 次/分钟/IP（在 discovery
	// 与 state 处理之前拒绝，避免流程表与 IdP 发现被洪水打满）。
	oidcStartRateLimit    = 10
	oidcCallbackRateLimit = 20
	authRateWindow        = time.Minute

	// T2：密码重置令牌 TTL。
	resetTokenTTL = time.Hour

	// T4-A1：平台 step-up 有效期（TOTP/恢复码二次验证）。
	platformStepUpWindow = 15 * time.Minute
)

// T2 硬上限与邀请/令牌 TTL 约束（private 不启用上限；上限检查由 store 在
// 事务/锁内完成）。
const (
	maxPendingInvitesPerTeam = 20
	maxAPITokensPerUserTeam  = 5
	maxInviteUses            = 20
	minInviteTTL             = time.Hour
	defaultInviteTTL         = 7 * 24 * time.Hour
	maxInviteTTL             = 30 * 24 * time.Hour
)

// DeploymentMode 是部署模式（同一镜像）：private（默认，单团队）或 saas。
type DeploymentMode string

const (
	ModePrivate DeploymentMode = "private"
	ModeSaaS    DeploymentMode = "saas"
)

// SMTPConfig 是邮件发送配置。Host/Port/From 均非空视为已启用。
type SMTPConfig struct {
	Host string
	Port int
	User string
	Pass string
	From string
}

// Enabled 报告邮件通道是否配置完整。
func (c SMTPConfig) Enabled() bool {
	return c.Host != "" && c.Port > 0 && c.From != ""
}

// SendMailFunc 是可注入的邮件发送实现（测试/自定义通道）。
// 实现必须尊重 ctx：超时/取消后应尽快返回。真实 SMTP 走带 deadline 的实现；
// 注入实现若不返回，调用方最多占用一个受限的异步发送槽位（见 dispatch），
// 不会按请求无限增长 goroutine。
type SendMailFunc func(ctx context.Context, to, subject, body string) error

// OIDCConfig 是 OIDC 登录配置。AutoProvision 为 nil 时默认：saas=true、
// private=false（仅允许显式绑定）。DefaultRole 用于 private 自动建号入队。
type OIDCConfig struct {
	Enabled       bool
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	Scopes        []string
	Label         string
	AutoProvision *bool
	DefaultRole   store.TeamRole
}

// AuthConfig 是管理面认证配置。认证始终开启；登录以 users 表为准。
type AuthConfig struct {
	Mode          DeploymentMode
	PublicBaseURL string // 邮件链接基址（saas 启用邮件时必填）
	CookieSecure  bool   // 置于 nginx TLS 之后时开启
	SMTP          SMTPConfig
	SendMail      SendMailFunc // 非 nil 时替代 SMTP（测试/外部通道）
	OIDC          *OIDCConfig

	// SessionBackend 是会话/限流/OIDC flow 后端：memory（默认，单实例）或
	// redis（HA，多实例共享）。redis 后端不可用时认证 fail-closed（503）。
	SessionBackend string
	Redis          sharedstate.RedisConfig

	// FlowStore 可注入自定义 OIDC flow 存储（测试/嵌入）；nil 时按
	// SessionBackend 创建。会话与限流后端不支持注入。
	FlowStore sharedstate.FlowStore

	// PlatformStepUpSecret 是平台 step-up Cookie 的 HMAC 共享密钥（hex 或
	// base64）。HA 部署必须配置相同值；为空时每实例随机生成（仅适合单实例）。
	PlatformStepUpSecret string
}

// 会话后端名称。
const (
	SessionBackendMemory = "memory"
	SessionBackendRedis  = "redis"
)

type authState struct {
	mode          DeploymentMode
	publicBaseURL string
	secure        bool
	smtp          SMTPConfig
	sendMail      SendMailFunc
	mailSlots     chan struct{} // 有界异步发信槽位（挂起的注入实现不会无限增长）
	log           *slog.Logger
	store         store.Store
	oidc          *oidcRuntime // nil = OIDC 未启用
	stepUpKey     []byte       // 平台 step-up Cookie 的 HMAC 密钥
	sessions      sharedstate.SessionStore
	limiter       sharedstate.Limiter
}

// session 是会话记录（sharedstate.Session 别名）；角色每次请求按团队成员
// 关系实时解析。平台 step-up 不再存于会话（HA 边界）：由签名 Cookie 承载。
type session = sharedstate.Session

// sessionInfo 是认证中间件放入请求上下文的信息。
type sessionInfo struct {
	Token   string
	Session session
	User    store.User
	Team    store.Team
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

// activeTeamID 返回请求的活动团队作用域（会话中的 active_team）。
// 业务路由均在认证中间件之后，正常请求不会返回 0。
func activeTeamID(r *http.Request) uint64 {
	if si, ok := sessionFrom(r); ok {
		return si.Session.ActiveTeamID
	}
	return 0
}

func newAuthState(cfg AuthConfig, st store.Store, log *slog.Logger) (*authState, error) {
	if st == nil {
		return nil, errors.New("httpapi: store required")
	}
	mode := cfg.Mode
	if mode == "" {
		mode = ModePrivate
	}
	switch mode {
	case ModePrivate, ModeSaaS:
	default:
		return nil, fmt.Errorf("deployment_mode: must be %q or %q", ModePrivate, ModeSaaS)
	}
	stepUpKey, err := ParsePlatformStepUpSecret(cfg.PlatformStepUpSecret)
	if err != nil {
		return nil, err
	}
	if len(stepUpKey) == 0 {
		stepUpKey = make([]byte, 32)
		if _, err := rand.Read(stepUpKey); err != nil {
			return nil, fmt.Errorf("generate platform step-up secret: %w", err)
		}
		if mode == ModeSaaS {
			log.Warn("platform_stepup_secret is not configured: generated an ephemeral secret; " +
				"HA deployments must configure the same shared secret on every instance")
		}
	}
	a := &authState{
		mode:          mode,
		publicBaseURL: strings.TrimRight(cfg.PublicBaseURL, "/"),
		secure:        cfg.CookieSecure,
		smtp:          cfg.SMTP,
		sendMail:      cfg.SendMail,
		mailSlots:     make(chan struct{}, maxConcurrentMailSends),
		log:           log,
		store:         st,
		stepUpKey:     stepUpKey,
	}
	var flowStore sharedstate.FlowStore = cfg.FlowStore
	switch strings.TrimSpace(cfg.SessionBackend) {
	case "", SessionBackendMemory:
		a.sessions = sharedstate.NewMemorySessionStore()
		a.limiter = sharedstate.NewMemoryLimiter()
		if flowStore == nil {
			flowStore = sharedstate.NewMemoryFlowStore()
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
		a.limiter = sharedstate.NewRedisLimiter(rs.Client())
		if flowStore == nil {
			flowStore = sharedstate.NewRedisFlowStore(rs.Client())
		}
	default:
		return nil, fmt.Errorf("session_backend: must be %q or %q", SessionBackendMemory, SessionBackendRedis)
	}
	oidc, err := newOIDCRuntime(cfg.OIDC, mode, cfg.CookieSecure, flowStore)
	if err != nil {
		return nil, err
	}
	a.oidc = oidc
	return a, nil
}

// ParsePlatformStepUpSecret 解码 platform_stepup_secret（hex 或 base64，
// 至少 16 字节）；空值返回 nil（调用方生成临时随机密钥）。
func ParsePlatformStepUpSecret(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) >= 16 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) >= 16 {
			return b, nil
		}
	}
	return nil, errors.New("platform_stepup_secret: must be hex or base64 encoding at least 16 bytes")
}

// sessionTokenHash 是 step-up Cookie 对会话 Cookie token 的绑定值。
func sessionTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type platformStepUpPayload struct {
	UserID    uint64 `json:"uid"`
	ExpiresAt int64  `json:"exp"` // Unix 秒
	Session   string `json:"sid"` // hex(sha256(session token))
}

// signPlatformStepUp 生成 step-up Cookie 值：v1.<base64url(payload)>.<base64url(hmac)>。
func (a *authState) signPlatformStepUp(userID uint64, sessionToken string, expiresAt time.Time) string {
	raw, _ := json.Marshal(platformStepUpPayload{
		UserID:    userID,
		ExpiresAt: expiresAt.Unix(),
		Session:   sessionTokenHash(sessionToken),
	})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, a.stepUpKey)
	mac.Write([]byte(platformStepUpVersion))
	mac.Write([]byte("."))
	mac.Write([]byte(payload))
	return platformStepUpVersion + "." + payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// verifyPlatformStepUp 校验签名、有效期、用户与当前会话绑定；任何失败均
// 视为未 step-up（不泄露具体原因）。
func (a *authState) verifyPlatformStepUp(r *http.Request, userID uint64, sessionToken string, now time.Time) bool {
	c, err := r.Cookie(platformStepUpCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 || parts[0] != platformStepUpVersion {
		return false
	}
	mac := hmac.New(sha256.New, a.stepUpKey)
	mac.Write([]byte(parts[0]))
	mac.Write([]byte("."))
	mac.Write([]byte(parts[1]))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(got, want) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var p platformStepUpPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return false
	}
	if p.UserID != userID || p.Session != sessionTokenHash(sessionToken) {
		return false
	}
	return now.Unix() <= p.ExpiresAt
}

// setPlatformStepUpCookie 下发平台 step-up Cookie（HttpOnly、SameSite=Lax、
// 仅 /v1/platform；Secure 跟随部署配置）。
func (a *authState) setPlatformStepUpCookie(w http.ResponseWriter, userID uint64, sessionToken string, now time.Time) time.Time {
	expires := now.Add(platformStepUpWindow)
	http.SetCookie(w, &http.Cookie{
		Name:     platformStepUpCookieName,
		Value:    a.signPlatformStepUp(userID, sessionToken, expires),
		Path:     platformStepUpCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.secure,
		MaxAge:   int(platformStepUpWindow / time.Second),
	})
	return expires
}

func clearPlatformStepUpCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     platformStepUpCookieName,
		Value:    "",
		Path:     platformStepUpCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
	})
}

func (a *authState) mailEnabled() bool {
	return a.sendMail != nil || a.smtp.Enabled()
}

// signupEnabled 仅 saas 且邮件通道 + public_base_url 就绪时开放（fail-closed）。
func (a *authState) signupEnabled() bool {
	return a.mode == ModeSaaS && a.mailEnabled() && a.publicBaseURL != ""
}

// resetEnabled 报告自助找回密码是否开放（saas + 邮件 + 链接基址，fail-closed）。
func (a *authState) resetEnabled() bool {
	return a.mode == ModeSaaS && a.mailEnabled() && a.publicBaseURL != ""
}

// isPublicPath 报告路径是否无需会话：healthz + 公开认证端点 + 幂等登出。
func isPublicPath(p string) bool {
	switch p {
	case "/v1/healthz",
		"/v1/logout",
		"/v1/auth/methods",
		"/v1/auth/signup",
		"/v1/auth/verify-email",
		"/v1/auth/verify-email/resend",
		"/v1/auth/local/login",
		"/v1/auth/password/forgot",
		"/v1/auth/password/reset",
		"/v1/auth/oidc/start",
		"/v1/auth/oidc/callback":
		return true
	}
	return false
}

// allowedWhileRestricted 定义受限会话可访问的路径。
func allowedWhileRestricted(path string, mustChange bool) bool {
	switch path {
	case "/v1/logout", "/v1/auth/me", "/v1/auth/password":
		return true
	case "/v1/auth/verify-email", "/v1/auth/verify-email/resend":
		return !mustChange // must_change 时要求先改密
	}
	return false
}

// platformOnlyAllowed 报告 platform-only 会话（ActiveTeamID=0）可访问的路径：
// 账户/平台自身路径放行，其余租户业务路径一律 403 no_active_team。
func platformOnlyAllowed(path string) bool {
	switch path {
	case "/v1/logout", "/v1/auth/me", "/v1/auth/password", "/v1/auth/switch-team":
		return true
	}
	if strings.HasPrefix(path, "/v1/auth/totp/") {
		return true
	}
	return isPlatformPath(path)
}

// wrap 保护全部非公开路径：解析 Cookie 会话、实时解析团队角色并执行
// 未验证邮箱 / 必须改密限制。所有非公开路径都必须是已登录会话。
//
// 身份优先级（§7）：请求带 Authorization: Bearer 时只按 API Token 解析，
// 完全忽略 Cookie 且绝不回退；Bearer 仅可访问业务资源白名单，且不受 CSRF
// Origin 约束（非浏览器客户端无 Origin）。
func (a *authState) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		// 模式边界：平台/billing API 仅 saas 暴露；private 一律 404（在认证
		// 之前返回，避免泄露平台端点存在性）。
		if a.mode == ModePrivate && isPlatformPath(path) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		public := isPublicPath(path)

		if raw, ok := bearerCredential(r); ok {
			// healthz 无身份语义，带 Bearer 也放行（探针可能带任意头）。
			if path == "/v1/healthz" {
				next.ServeHTTP(w, r)
				return
			}
			if !bearerAllowedPath(path, r.Method) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			si, ok := a.loadBearerSession(r.Context(), raw)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			if si.Team.Suspended() {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "team_suspended",
					"message": "团队已被停用",
				})
				return
			}
			if si.User.MustChangePassword {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "password_change_required",
					"message": "须先修改初始密码",
				})
				return
			}
			if a.mode == ModeSaaS && !si.User.EmailVerified {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "email_unverified",
					"message": "请先验证邮箱",
				})
				return
			}
			ctx := context.WithValue(r.Context(), ctxKey{}, si)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// 缺省 Origin/Referer 只允许用于无需会话的公开端点（CLI/测试）；
		// 一旦请求携带会话 Cookie（含公开端点上的 cookie 认证），写操作必须是同源。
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
		var team store.Team
		if sess.ActiveTeamID == 0 {
			// platform-only 会话：无租户上下文，仅平台管理员可用。角色/成员
			// 关系不存在，跳过团队解析；平台权限每次请求实时校验。
			admin, err := a.store.IsPlatformAdmin(ctx, sess.UserID)
			if err != nil {
				a.log.Error("platform-only session: check admin", "err", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
				return
			}
			if !admin {
				a.revokeSessionBestEffort(ctx, token)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			if !platformOnlyAllowed(path) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "no_active_team",
					"message": "当前会话无活动团队，请先切换到团队",
				})
				return
			}
			sess.Username = user.Username
			sess.Role = ""
		} else {
			// 角色按团队成员关系实时解析：改角色/移交无需撤销会话。
			member, err := a.store.GetTeamMember(ctx, sess.ActiveTeamID, sess.UserID)
			if err != nil {
				a.revokeSessionBestEffort(ctx, token)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			team, err = a.store.GetTeam(ctx, sess.ActiveTeamID)
			if err != nil {
				a.revokeSessionBestEffort(ctx, token)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			// 停用团队：租户 API 一律 403 team_suspended；平台端点例外（平台权限
			// 与租户 active_team 分离，管理员仍可恢复团队）。
			if team.Suspended() && !isPlatformPath(path) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "team_suspended",
					"message": "团队已被停用，请联系平台管理员",
				})
				return
			}
			sess.Username = user.Username
			sess.Role = member.Role
		}

		if user.MustChangePassword && !allowedWhileRestricted(r.URL.Path, true) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "password_change_required",
				"message": "须先修改初始密码",
			})
			return
		}
		// 邮箱验证仅 saas 强制；private 账号由主管理员创建/种子，无邮箱也可正常使用。
		if a.mode == ModeSaaS && !user.EmailVerified && !allowedWhileRestricted(r.URL.Path, false) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "email_unverified",
				"message": "请先验证邮箱",
			})
			return
		}
		si := sessionInfo{Token: token, Session: sess, User: user, Team: team}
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

// issueSession 签发会话。authAt 是凭据验证开始时刻（密码/身份校验之前捕获），
// 会话存储用它拒绝"登录与密码重置/禁用撤销并发"的竞态：若用户在验证期间
// 被全量撤销，Create 返回 sharedstate.ErrSessionRevoked。
func (a *authState) issueSession(ctx context.Context, w http.ResponseWriter, user store.User, team store.Team, role store.TeamRole, method string, authAt time.Time) (string, error) {
	token, err := newSessionToken()
	if err != nil {
		return "", err
	}
	// team 0 = platform-only 会话（无租户角色）；防御性清空角色。
	if team.ID == 0 {
		role = ""
	}
	now := time.Now()
	err = a.sessions.Create(ctx, token, session{
		UserID:       user.ID,
		Username:     user.Username,
		ActiveTeamID: team.ID,
		Role:         role,
		Method:       method,
		CreatedAt:    now,
		LastSeen:     now,
		ExpiresAt:    now.Add(sessionAbsoluteTTL),
	}, authAt, maxSessionsPerUser)
	if err != nil {
		return "", err
	}
	a.setCookie(w, token)
	return token, nil
}

// issueSessionFailed 统一映射会话签发错误：撤销竞态（验证期间发生密码重置/
// 禁用等）按认证失败处理；其它存储故障 503 fail-closed。
func (a *authState) issueSessionFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, sharedstate.ErrSessionRevoked) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "invalid_credentials",
			"message": "凭据已失效，请使用最新凭据重新登录",
		})
		return
	}
	a.storageUnavailable(w, err)
}

// rotateSession 注销旧 token 并以新 token 重发会话（保留绝对过期时间）。
// 先删旧再建新，避免创建上限误淘汰其它在线会话；创建失败时旧会话已失效
// （调用方返回 401/503，用户重新登录即可）。
//
// 当前会话已在中间件中通过校验，因此轮换视为"在最近一次全量撤销之后重新
// 签发"：Create 的 authAt 取撤销之后的当前时间（本函数内删除旧 token 之后
// 再捕获），这样改密（DeleteByUser 保留当前 token）后的轮换不会被撤销时间
// 戳拒绝，而并发登录携带的旧 authAt 仍会被拒绝。
func (a *authState) rotateSession(ctx context.Context, w http.ResponseWriter, oldToken string, mutate func(*session)) error {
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
	cp := old
	if mutate != nil {
		mutate(&cp)
	}
	cp.LastSeen = now
	if err := a.sessions.Delete(ctx, oldToken); err != nil {
		return err
	}
	if err := a.sessions.Create(ctx, token, cp, time.Now(), maxSessionsPerUser); err != nil {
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
	// Get 返回的记录 LastSeen 可能尚未刷新（Redis Touch 节流）；中间件只使用
	// 身份字段，不影响空闲判定（由存储层负责）。
	return c.Value, s, true, nil
}

func (a *authState) revokeSession(ctx context.Context, token string) error {
	return a.sessions.Delete(ctx, token)
}

// revokeSessionBestEffort 用于已判定无效的会话清理：存储故障只记录日志，
// 当前请求仍按未认证处理（后续请求会再次尝试）。
func (a *authState) revokeSessionBestEffort(ctx context.Context, token string) {
	if err := a.revokeSession(ctx, token); err != nil {
		a.log.Warn("revoke invalid session", "err", err)
	}
}

// revokeUserSessions 撤销用户的全部会话；exceptToken 非空时保留该会话。
func (a *authState) revokeUserSessions(ctx context.Context, userID uint64, exceptToken string) error {
	return a.sessions.DeleteByUser(ctx, userID, exceptToken)
}

// revokeTeamSessions 撤销某用户在指定团队的会话（成员移除/降级回收）。
func (a *authState) revokeTeamSessions(ctx context.Context, teamID, userID uint64, exceptToken string) error {
	return a.sessions.DeleteByTeamUser(ctx, teamID, userID, exceptToken)
}

// revokeAllTeamSessions 撤销 active_team=teamID 的全部会话（团队删除/停用）。
func (a *authState) revokeAllTeamSessions(ctx context.Context, teamID uint64) error {
	return a.sessions.DeleteByTeam(ctx, teamID)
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

// storageUnavailable 是 Redis 后端故障的 fail-closed 响应：认证状态不可用
// 时拒绝请求，绝不回退到进程内状态。
func (a *authState) storageUnavailable(w http.ResponseWriter, err error) {
	a.log.Error("auth storage unavailable", "err", err)
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{
		"error":   "storage_unavailable",
		"message": "认证状态存储不可用，请稍后重试",
	})
}

// writeRateLimited 是统一的固定窗口限流拒绝响应。
func writeRateLimited(w http.ResponseWriter) {
	writeJSON(w, http.StatusTooManyRequests, map[string]string{
		"error":   "rate_limited",
		"message": "请求过于频繁，请稍后重试",
	})
}

// allowRate 是固定窗口限流；返回 err 时调用方必须 503 fail-closed。
func (a *authState) allowRate(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	return a.limiter.Allow(ctx, key, limit, window)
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
	Email              string `json:"email,omitempty"`
	EmailVerified      bool   `json:"email_verified"`
	MustChangePassword bool   `json:"must_change_password"`
	TOTPEnabled        bool   `json:"totp_enabled"`
	PlatformAdmin      bool   `json:"platform_admin"`
}

type teamView struct {
	ID        uint64         `json:"id"`
	Name      string         `json:"name"`
	Kind      store.TeamKind `json:"kind"`
	Role      store.TeamRole `json:"role"`
	Suspended bool           `json:"suspended"`
}

func (a *authState) userView(ctx context.Context, u store.User) authUserView {
	v := authUserView{
		ID:                 u.ID,
		Username:           u.Username,
		Email:              u.Email,
		EmailVerified:      u.EmailVerified,
		MustChangePassword: u.MustChangePassword,
		TOTPEnabled:        u.TOTPEnabled,
	}
	// 平台标记只用于控制台导航；平台 API 每次请求仍独立校验（fail-closed）。
	if ok, err := a.store.IsPlatformAdmin(ctx, u.ID); err == nil {
		v.PlatformAdmin = ok
	}
	return v
}

func (a *authState) teamsForUser(ctx context.Context, userID uint64) ([]teamView, error) {
	teams, err := a.store.ListTeamsForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]teamView, 0, len(teams))
	for _, t := range teams {
		m, err := a.store.GetTeamMember(ctx, t.ID, userID)
		if err != nil {
			continue
		}
		out = append(out, teamView{ID: t.ID, Name: t.Name, Kind: t.Kind, Role: m.Role, Suspended: t.Suspended()})
	}
	return out, nil
}

// authPayload 构造登录/me/切换团队响应。activeTeamID=0 表示 platform-only
// 会话：active_team 为 null（teams 列表仍包含该用户的全部团队，含已停用）。
func (a *authState) authPayload(ctx context.Context, u store.User, activeTeamID uint64) (map[string]any, error) {
	teams, err := a.teamsForUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	var active *teamView
	if activeTeamID != 0 {
		for i := range teams {
			if teams[i].ID == activeTeamID {
				active = &teams[i]
				break
			}
		}
		if active == nil {
			return nil, store.ErrNotFound
		}
	}
	return map[string]any{"user": a.userView(ctx, u), "teams": teams, "active_team": active}, nil
}

// errTeamSuspended 表示用户的团队均已被平台停用（登录时区分 no_team）。
var errTeamSuspended = errors.New("team suspended")

// pickActiveTeam 选择登录后的默认团队：saas 优先个人团队，否则首个团队；
// 已停用团队一律跳过。全部团队停用时返回 errTeamSuspended，无团队返回
// store.ErrNotFound（调用方映射 team_suspended / no_team）。
func (a *authState) pickActiveTeam(ctx context.Context, userID uint64) (teamView, error) {
	teams, err := a.teamsForUser(ctx, userID)
	if err != nil {
		return teamView{}, err
	}
	if len(teams) == 0 {
		return teamView{}, store.ErrNotFound
	}
	eligible := make([]teamView, 0, len(teams))
	for _, t := range teams {
		if !t.Suspended {
			eligible = append(eligible, t)
		}
	}
	if len(eligible) == 0 {
		return teamView{}, errTeamSuspended
	}
	if a.mode == ModeSaaS {
		for _, t := range eligible {
			if t.Kind == store.TeamPersonal {
				return t, nil
			}
		}
	}
	return eligible[0], nil
}

// —— 公开认证端点 ——

func (a *authState) handleMethods(w http.ResponseWriter, _ *http.Request) {
	methods := []string{"local"}
	body := map[string]any{
		"methods":         methods,
		"signup_enabled":  a.signupEnabled(),
		"mail_enabled":    a.mailEnabled(),
		"reset_enabled":   a.resetEnabled(),
		"deployment_mode": string(a.mode),
	}
	if a.oidc != nil {
		methods = append(methods, "oidc")
		body["methods"] = methods
		body["oidc"] = map[string]any{
			"enabled":   true,
			"label":     a.oidc.label,
			"start_url": "/v1/auth/oidc/start",
		}
	}
	writeJSON(w, http.StatusOK, body)
}

func (a *authState) handleSignup(w http.ResponseWriter, r *http.Request) {
	if a.mode != ModeSaaS {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if !a.signupEnabled() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "signup_disabled",
			"message": "自助注册未开放（未配置邮件通道）",
		})
		return
	}
	// 按客户端 IP 限流（注册会发信 + 建号，防止批量滥用/邮件轰炸）。
	okRate, err := a.allowRate(r.Context(), "signup:ip:"+clientIP(r), signupRateLimit, authRateWindow)
	if err != nil {
		a.storageUnavailable(w, err)
		return
	}
	if !okRate {
		writeRateLimited(w)
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Username string `json:"username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email", "message": "邮箱格式不正确"})
		return
	}
	if len(req.Password) < 8 || len(req.Password) > 72 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password", "message": "密码长度需在 8–72 字节"})
		return
	}
	username := strings.TrimSpace(req.Username)
	autoUsername := username == ""
	if !autoUsername {
		if err := validateUsername(username); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username", "message": err.Error()})
			return
		}
	}
	ctx := r.Context()

	// 邮箱已存在：恒返回同一 202（不泄露），未验证则补发验证邮件。
	if existing, err := a.store.GetUserByUsernameOrEmail(ctx, email); err == nil {
		if existing.Email != "" && strings.EqualFold(existing.Email, email) && !existing.EmailVerified && !existing.Disabled {
			a.sendVerification(ctx, existing)
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	base := username
	if autoUsername {
		base = deriveUsername(email)
	}
	attempts := 1
	if autoUsername {
		attempts = 5
	}
	var created store.User
	for i := 0; i < attempts; i++ {
		candidate := base
		if i > 0 {
			candidate = fmt.Sprintf("%s%d", base, i+1)
		}
		u := store.User{
			Username:      candidate,
			Email:         email,
			PasswordHash:  string(hash),
			EmailVerified: false,
		}
		team := store.Team{Slug: newTeamSlug(candidate, 4), Name: candidate, Kind: store.TeamPersonal}
		uid, _, cerr := a.store.CreateUserWithTeamOwner(ctx, u, team)
		if cerr == nil {
			u.ID = uid
			created = u
			break
		}
		if errors.Is(cerr, store.ErrExists) {
			// 可能是邮箱并发注册或团队 slug 冲突：邮箱命中按既有账号处理。
			if existing, err := a.store.GetUserByUsernameOrEmail(ctx, email); err == nil &&
				existing.Email != "" && strings.EqualFold(existing.Email, email) {
				a.sendVerification(ctx, existing)
				writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
				return
			}
			if !autoUsername {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "username_taken", "message": "用户名已被占用"})
				return
			}
			continue // slug 冲突：换后缀重试
		}
		a.log.Error("signup create user failed", "err", cerr)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	if created.ID == 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "signup_conflict", "message": "无法分配用户名，请显式指定"})
		return
	}
	a.log.Info("signup created", "user", created.Username, "email", created.Email, "ip", clientIP(r))
	a.auditAccount(ctx, r, created.ID, created.Username, "auth.signup", "user:"+fmt.Sprint(created.ID), nil)
	a.sendVerification(ctx, created)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
}

func (a *authState) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token", "message": "验证链接无效或已过期"})
		return
	}
	sum := sha256.Sum256([]byte(req.Token))
	uid, err := a.store.ConsumeUserToken(r.Context(), store.UserTokenVerifyEmail, sum[:], time.Now())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token", "message": "验证链接无效或已过期"})
		return
	}
	if err := a.store.SetUserEmailVerified(r.Context(), uid, true); err != nil {
		a.log.Error("set email verified", "user_id", uid, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	verifiedName := ""
	if u, err := a.store.GetUserByID(r.Context(), uid); err == nil {
		verifiedName = u.Username
	}
	a.auditAccount(r.Context(), r, uid, verifiedName, "auth.verify_email", "user:"+fmt.Sprint(uid), nil)
	a.log.Info("email verified", "user_id", uid)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *authState) handleResendVerification(w http.ResponseWriter, r *http.Request) {
	if a.mode != ModeSaaS || !a.mailEnabled() {
		// 非 saas/未配置邮件：保持恒 202（不泄露部署/账号状态），也不做限流。
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
		return
	}
	// 重发邮件同样按 IP 限流；仍恒 202 以免邮箱枚举（429 不含账号信息）。
	okRate, rerr := a.allowRate(r.Context(), "resend:ip:"+clientIP(r), resendRateLimit, authRateWindow)
	if rerr != nil {
		a.storageUnavailable(w, rerr)
		return
	}
	if !okRate {
		writeRateLimited(w)
		return
	}
	// 恒 202，避免邮箱枚举；同时使该用户旧验证令牌失效（CreateUserToken 语义）。
	defer writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		return
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		return
	}
	u, err := a.store.GetUserByUsernameOrEmail(r.Context(), email)
	if err != nil || u.Disabled || u.EmailVerified || u.Email == "" || !strings.EqualFold(u.Email, email) {
		return
	}
	a.sendVerification(r.Context(), u)
}

func (a *authState) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EmailOrUsername string `json:"email_or_username"`
		Password        string `json:"password"`
		TOTP            string `json:"totp"`
		RecoveryCode    string `json:"recovery_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	login := strings.TrimSpace(req.EmailOrUsername)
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
		generic(http.StatusUnauthorized, "invalid_credentials", "邮箱/用户名或密码错误")
		return
	}
	u, err := a.store.GetUserByUsernameOrEmail(ctx, login)
	if err != nil {
		// 未知账号也执行一次 bcrypt，收敛时间侧信道。
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5B0G1s5Q1j5o5W5n5J5T5Y5Z5Y5Z5"), []byte(req.Password))
		if !recordFailure("ip:" + ip) {
			return
		}
		a.auditAccount(ctx, r, 0, login, "login.failure", "login:unknown", map[string]any{"reason": "invalid_credentials"})
		generic(http.StatusUnauthorized, "invalid_credentials", "邮箱/用户名或密码错误")
		return
	}
	locked, err := a.userLocked(ctx, u.ID)
	if err != nil {
		a.storageUnavailable(w, err)
		return
	}
	if locked {
		a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "locked"})
		generic(http.StatusTooManyRequests, "locked", "尝试次数过多，请稍后重试")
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
		generic(http.StatusUnauthorized, "invalid_credentials", "邮箱/用户名或密码错误")
		return
	}
	if u.Disabled {
		a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "account_disabled"})
		generic(http.StatusUnauthorized, "account_disabled", "账号已被禁用，请联系管理员")
		return
	}
	loginMethod := "local"
	if u.TOTPEnabled {
		switch {
		case req.TOTP != "":
			if !totpValidate(u.TOTPSecret, req.TOTP, time.Now()) {
				if !recordFailure("ip:" + ip) {
					return
				}
				if !recordFailure("user:" + fmt.Sprint(u.ID)) {
					return
				}
				a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "invalid_totp"})
				generic(http.StatusUnauthorized, "invalid_totp", "动态验证码不正确")
				return
			}
			loginMethod = "totp"
		case req.RecoveryCode != "":
			sum := sha256.Sum256([]byte(normalizeRecoveryCode(req.RecoveryCode)))
			if err := a.store.ConsumeRecoveryCode(ctx, u.ID, sum[:], time.Now()); err != nil {
				if !recordFailure("ip:" + ip) {
					return
				}
				if !recordFailure("user:" + fmt.Sprint(u.ID)) {
					return
				}
				a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "invalid_recovery_code"})
				generic(http.StatusUnauthorized, "invalid_recovery_code", "恢复码不正确")
				return
			}
			loginMethod = "recovery_code"
		default:
			generic(http.StatusUnauthorized, "totp_required", "需要动态验证码")
			return
		}
	}
	team, err := a.pickActiveTeam(ctx, u.ID)
	if err != nil && (errors.Is(err, errTeamSuspended) || errors.Is(err, store.ErrNotFound)) {
		// 平台管理员不因租户状态被锁死：无可用团队（全部停用/无团队）时签发
		// platform-only 会话（ActiveTeamID=0），仅可访问账户与平台端点。
		admin, aerr := a.store.IsPlatformAdmin(ctx, u.ID)
		if aerr != nil {
			a.log.Error("login: check platform admin", "err", aerr)
			generic(http.StatusInternalServerError, "internal", "登录失败")
			return
		}
		if admin && (a.mode != ModeSaaS || u.EmailVerified) {
			if _, err := a.issueSession(ctx, w, u, store.Team{}, "", "local", authAt); err != nil {
				a.issueSessionFailed(w, err)
				return
			}
			payload, perr := a.authPayload(ctx, u, 0)
			if perr != nil {
				a.log.Error("auth payload (platform-only)", "err", perr)
				generic(http.StatusInternalServerError, "internal", "登录失败")
				return
			}
			if err := a.resetFailures(ctx, "ip:"+ip, "user:"+fmt.Sprint(u.ID)); err != nil {
				a.storageUnavailable(w, err)
				return
			}
			_ = a.store.TouchUserLogin(ctx, u.ID, time.Now())
			a.auditAccount(ctx, r, u.ID, u.Username, "login.success", "user:"+fmt.Sprint(u.ID),
				map[string]any{"method": loginMethod, "team_id": 0, "platform_only": true})
			a.log.Info("login ok (platform-only)", "user", u.Username, "ip", ip)
			writeJSON(w, http.StatusOK, payload)
			return
		}
	}
	if err != nil {
		if errors.Is(err, errTeamSuspended) {
			a.log.Warn("login: all teams suspended", "user_id", u.ID)
			a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "team_suspended"})
			generic(http.StatusForbidden, "team_suspended", "团队已被停用，请联系平台管理员")
			return
		}
		a.log.Warn("login: user has no team", "user_id", u.ID, "err", err)
		a.auditAccount(ctx, r, u.ID, u.Username, "login.failure", "user:"+fmt.Sprint(u.ID), map[string]any{"reason": "no_team"})
		generic(http.StatusForbidden, "no_team", "账号未归属任何团队，请联系管理员")
		return
	}
	if _, err := a.issueSession(ctx, w, u, store.Team{ID: team.ID}, team.Role, "local", authAt); err != nil {
		a.issueSessionFailed(w, err)
		return
	}
	if err := a.resetFailures(ctx, "ip:"+ip, "user:"+fmt.Sprint(u.ID)); err != nil {
		a.storageUnavailable(w, err)
		return
	}
	_ = a.store.TouchUserLogin(ctx, u.ID, time.Now())
	a.auditAccount(ctx, r, u.ID, u.Username, "login.success", "user:"+fmt.Sprint(u.ID),
		map[string]any{"method": loginMethod, "team_id": team.ID})
	a.log.Info("login ok", "user", u.Username, "team_id", team.ID, "ip", ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":        a.userView(ctx, u),
		"active_team": team,
	})
}

func (a *authState) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if err := a.revokeSession(r.Context(), c.Value); err != nil {
			a.storageUnavailable(w, err)
			return
		}
	}
	clearSessionCookie(w, a.secure)
	clearPlatformStepUpCookie(w, a.secure)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// —— 已认证端点 ——

func (a *authState) handleMe(w http.ResponseWriter, r *http.Request) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	payload, err := a.authPayload(r.Context(), si.User, si.Session.ActiveTeamID)
	if err != nil {
		a.log.Error("auth me", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (a *authState) handleSwitchTeam(w http.ResponseWriter, r *http.Request) {
	if a.mode == ModePrivate {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		TeamID uint64 `json:"team_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.TeamID == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team_id: required"})
		return
	}
	member, err := a.store.GetTeamMember(r.Context(), req.TeamID, si.User.ID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	team, err := a.store.GetTeam(r.Context(), req.TeamID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	if team.Suspended() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "team_suspended",
			"message": "团队已被停用，无法切换",
		})
		return
	}
	err = a.rotateSession(r.Context(), w, si.Token, func(s *session) {
		s.ActiveTeamID = req.TeamID
		s.Role = member.Role
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		a.storageUnavailable(w, err)
		return
	}
	payload, err := a.authPayload(r.Context(), si.User, req.TeamID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	a.log.Info("team switched", "user", si.User.Username, "team_id", req.TeamID)
	writeJSON(w, http.StatusOK, payload)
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
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password", "message": "新密码长度需在 8–72 字节"})
		return
	}
	u := si.User
	if u.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_password", "message": "旧密码不正确"})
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
		a.log.Error("clear must_change_password", "err", err)
	}
	// 自助改密：撤销其它会话与全部 API Token；当前会话换发新 token。
	// 会话存储故障不得跳过 API Token 撤销（否则 Redis 故障期间旧 Token 仍
	// 有效）；先完成凭据回收，再按结果返回 503。
	sessionErr := a.revokeUserSessions(r.Context(), u.ID, si.Token)
	if sessionErr != nil {
		a.log.Error("revoke sessions after password change", "user_id", u.ID, "err", sessionErr)
	}
	if n, err := a.store.DeleteAPITokensForUser(r.Context(), u.ID); err != nil {
		a.log.Warn("revoke api tokens after password change", "user_id", u.ID, "err", err)
	} else if n > 0 {
		a.log.Info("api tokens revoked after password change", "user_id", u.ID, "count", n)
	}
	if sessionErr != nil {
		a.storageUnavailable(w, sessionErr)
		return
	}
	a.auditAccount(r.Context(), r, u.ID, u.Username, "password.change", "user:"+fmt.Sprint(u.ID), nil)
	if err := a.rotateSession(r.Context(), w, si.Token, nil); err != nil {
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

// —— 邮箱验证 ——

// sendVerification 生成 32B 单次令牌（sha256 存库，TTL 24h）并发送链接。
// 发送失败只记录错误，不影响注册响应（避免泄露账号状态）。
func (a *authState) sendVerification(ctx context.Context, u store.User) {
	if u.Email == "" {
		return
	}
	raw, err := newRandomToken()
	if err != nil {
		a.log.Error("generate verify token", "err", err)
		return
	}
	sum := sha256.Sum256([]byte(raw))
	if err := a.store.CreateUserToken(ctx, store.UserToken{
		UserID:    u.ID,
		Kind:      store.UserTokenVerifyEmail,
		ExpiresAt: time.Now().Add(emailTokenTTL),
	}, sum[:]); err != nil {
		a.log.Error("store verify token", "user_id", u.ID, "err", err)
		return
	}
	link := a.publicBaseURL + "/verify#" + raw
	body := "请点击以下链接验证你的 teleporter 账号（24 小时内有效，仅可使用一次）：\n\n" +
		link + "\n\n如果这不是你本人的操作，请忽略本邮件。\n"
	mctx, cancel := context.WithTimeout(ctx, resetEmailTimeout)
	defer cancel()
	if err := a.deliver(mctx, u.Email, "验证你的 teleporter 账号", body); err != nil {
		a.log.Error("send verification email", "user_id", u.ID, "err", err)
	}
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

// —— 输入归一化 ——

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" {
		return "", errors.New("email required")
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || !strings.EqualFold(addr.Address, email) || !strings.Contains(addr.Address, "@") {
		return "", errors.New("invalid email")
	}
	return email, nil
}

func validateUsername(name string) error {
	if len(name) < 3 || len(name) > 32 {
		return errors.New("用户名长度需在 3–32 字符")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return errors.New("用户名仅允许字母、数字、点、下划线与连字符")
		}
	}
	return nil
}

// deriveUsername 由邮箱 local part 生成用户名（小写、保留 [a-z0-9._-]）。
func deriveUsername(email string) string {
	local := email
	if i := strings.IndexByte(email, '@'); i >= 0 {
		local = email[:i]
	}
	local = strings.ToLower(local)
	var b strings.Builder
	for _, r := range local {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), "._-")
	if len(s) < 3 {
		s = "user-" + s
	}
	if len(s) > 24 {
		s = s[:24]
	}
	return s
}

// newTeamSlug 生成团队内部 slug（不对外暴露）：名称清洗 + 随机后缀，冲突重试。
func newTeamSlug(name string, suffixBytes int) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(name) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "team"
	}
	if len(base) > 24 {
		base = strings.TrimRight(base[:24], "-")
	}
	suffix, err := newRandomHex(suffixBytes)
	if err != nil {
		suffix = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return base + "-" + suffix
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
