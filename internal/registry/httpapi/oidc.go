package httpapi

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/lanmusec/teleporter/internal/registry/sharedstate"
	"github.com/lanmusec/teleporter/internal/registry/store"
)

// OIDC 流程参数。state/nonce/PKCE verifier 均只存服务端；浏览器只持有
// HttpOnly 的 state Cookie。
const (
	oidcStateCookieName = "olreg_oidc_state"
	oidcStateCookiePath = "/v1/auth/oidc"
	oidcFlowTTL         = 10 * time.Minute
	oidcDiscoveryTTL    = 10 * time.Second
	oidcExchangeTTL     = 15 * time.Second
	maxOIDCFlows        = 4096
)

// OIDC 回调错误码（重定向到 /login?oidc_error=<code>，前端按码展示）。
const (
	oidcErrInvalidState    = "invalid_state"
	oidcErrIDP             = "idp_error"
	oidcErrTokenExchange   = "token_exchange"
	oidcErrInvalidToken    = "invalid_token"
	oidcErrEmailUnverified = "email_unverified"
	oidcErrNotProvisioned  = "not_provisioned"
	oidcErrAccountExists   = "account_exists"
	oidcErrDisabled        = "disabled"
	oidcErrTeamSuspended   = "team_suspended"
	oidcErrLinkConflict    = "link_conflict"
	oidcErrInternal        = "internal"
)

const (
	oidcFlowModeLogin = "login"
	oidcFlowModeLink  = "link"
)

// oidcFlow 是服务端流程状态（共享存储：memory 或 Redis，TTL 10m）。
type oidcFlow = sharedstate.OIDCFlow

type oidcRuntime struct {
	issuer        string
	clientID      string
	clientSecret  string
	redirectURL   string
	scopes        []string
	label         string
	autoProvision bool
	defaultRole   store.TeamRole
	secure        bool
	flows         sharedstate.FlowStore

	providerMu sync.Mutex
	provider   *oidc.Provider
	verifier   *oidc.IDTokenVerifier
	oauth      *oauth2.Config
}

// oidcSecureURL 报告 OIDC 端点 URL 是否可接受：必须 https；http 仅允许回环
// 主机（127.0.0.1/localhost/[::1]），便于开发与测试。
func oidcSecureURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		switch u.Hostname() {
		case "127.0.0.1", "localhost", "::1":
			return true
		}
	}
	return false
}

// newOIDCRuntime 解析 OIDC 配置（未启用返回 nil）。AutoProvision 缺省：
// saas=true、private=false；DefaultRole 缺省 viewer。flows 为共享流程存储
// （memory/redis，见 T4-C1）；nil 时退回进程内存储。
func newOIDCRuntime(cfg *OIDCConfig, mode DeploymentMode, secure bool, flows sharedstate.FlowStore) (*oidcRuntime, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}
	switch {
	case cfg.Issuer == "":
		return nil, errors.New("oidc.issuer: required")
	case cfg.ClientID == "":
		return nil, errors.New("oidc.client_id: required")
	case cfg.ClientSecret == "":
		return nil, errors.New("oidc.client_secret: required")
	case cfg.RedirectURL == "":
		return nil, errors.New("oidc.redirect_url: required")
	}
	if u, err := url.Parse(strings.TrimSpace(cfg.Issuer)); err != nil || !oidcSecureURL(u) {
		return nil, errors.New("oidc.issuer: must be an https URL (http only allowed for loopback hosts)")
	}
	if u, err := url.Parse(strings.TrimSpace(cfg.RedirectURL)); err != nil || !oidcSecureURL(u) {
		return nil, errors.New("oidc.redirect_url: must be an https URL (http only allowed for loopback hosts)")
	}
	role := cfg.DefaultRole
	if role == "" {
		role = store.RoleViewer
	}
	switch role {
	case store.RoleAdmin, store.RoleOperator, store.RoleViewer:
	default:
		return nil, errors.New("oidc.default_role: must be admin, operator or viewer")
	}
	auto := mode == ModeSaaS
	if cfg.AutoProvision != nil {
		auto = *cfg.AutoProvision
	}
	label := strings.TrimSpace(cfg.Label)
	if label == "" {
		label = "企业登录"
	}
	if flows == nil {
		flows = sharedstate.NewMemoryFlowStore()
	}
	return &oidcRuntime{
		issuer:        strings.TrimSpace(cfg.Issuer),
		clientID:      cfg.ClientID,
		clientSecret:  cfg.ClientSecret,
		redirectURL:   strings.TrimSpace(cfg.RedirectURL),
		scopes:        normalizeOIDCScopes(cfg.Scopes),
		label:         label,
		autoProvision: auto,
		defaultRole:   role,
		secure:        secure,
		flows:         flows,
	}, nil
}

// normalizeOIDCScopes 去重，并始终保证 openid 与 email（登录依赖已验证邮箱）；
// 未配置时附赠 profile。
func normalizeOIDCScopes(in []string) []string {
	out := make([]string, 0, len(in)+2)
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, s := range in {
		add(s)
	}
	if !seen[oidc.ScopeOpenID] {
		out = append([]string{oidc.ScopeOpenID}, out...)
	}
	if !seen[oidc.ScopeEmail] {
		out = append(out, oidc.ScopeEmail)
	}
	if len(in) == 0 {
		add("profile")
	}
	return out
}

// config 惰性发现 IdP 并缓存 provider/verifier/oauth2 配置。
func (o *oidcRuntime) config(ctx context.Context) (*oidc.IDTokenVerifier, *oauth2.Config, error) {
	o.providerMu.Lock()
	defer o.providerMu.Unlock()
	if o.provider != nil {
		return o.verifier, o.oauth, nil
	}
	dctx, cancel := context.WithTimeout(ctx, oidcDiscoveryTTL)
	defer cancel()
	p, err := oidc.NewProvider(dctx, o.issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc discovery: %w", err)
	}
	o.provider = p
	o.verifier = p.Verifier(&oidc.Config{ClientID: o.clientID})
	o.oauth = &oauth2.Config{
		ClientID:     o.clientID,
		ClientSecret: o.clientSecret,
		RedirectURL:  o.redirectURL,
		Scopes:       o.scopes,
		Endpoint:     p.Endpoint(),
	}
	return o.verifier, o.oauth, nil
}

// flowCapacity 报告清理过期流程后是否仍有空位（在 discovery 前快速失败）。
// 共享存储异常向上传播（调用方 fail-closed 503）。
func (o *oidcRuntime) flowCapacity(ctx context.Context) (bool, error) {
	return o.flows.HasCapacity(ctx, maxOIDCFlows)
}

// putFlow 清理过期流程后写入新流程；仍满则拒绝（返回 false），不淘汰在线流程。
func (o *oidcRuntime) putFlow(ctx context.Context, state string, f oidcFlow) (bool, error) {
	return o.flows.Put(ctx, state, f, maxOIDCFlows, oidcFlowTTL)
}

// takeFlow 单次消费 state 对应的流程（不存在/过期 → nil）。
func (o *oidcRuntime) takeFlow(ctx context.Context, state string) (*oidcFlow, error) {
	return o.flows.Take(ctx, state)
}

func (o *oidcRuntime) setStateCookie(w http.ResponseWriter, state string) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state,
		Path:     oidcStateCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   o.secure,
		MaxAge:   int(oidcFlowTTL / time.Second),
	})
}

func (o *oidcRuntime) clearStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     oidcStateCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   o.secure,
		MaxAge:   -1,
	})
}

// oidcErrorRedirect 只重定向到站内固定路径，避免 open redirect。
func oidcErrorRedirect(w http.ResponseWriter, r *http.Request, code string) {
	q := url.Values{}
	q.Set("oidc_error", code)
	http.Redirect(w, r, "/login?"+q.Encode(), http.StatusFound)
}

func (a *authState) oidcUnavailable(w http.ResponseWriter, err error) {
	a.log.Error("oidc provider unavailable", "err", err)
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "oidc_unavailable"})
}

// writeTooManyOIDCFlows 在流程表已满时拒绝发起新流程（不淘汰在线 state）。
func writeTooManyOIDCFlows(w http.ResponseWriter) {
	writeJSON(w, http.StatusTooManyRequests, map[string]string{
		"error":   "too_many_flows",
		"message": "登录请求过多，请稍后重试",
	})
}

// beginOIDCFlow 生成 state/nonce/PKCE 并重定向到 IdP 授权端点。
func (a *authState) beginOIDCFlow(w http.ResponseWriter, r *http.Request, mode string, userID uint64) {
	o := a.oidc
	if o == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	// 容量与限流都应在 discovery（最多 10s 串行）之前快速失败。
	hasCapacity, cerr := o.flowCapacity(r.Context())
	if cerr != nil {
		a.storageUnavailable(w, cerr)
		return
	}
	if !hasCapacity {
		writeTooManyOIDCFlows(w)
		return
	}
	_, oauthCfg, err := o.config(r.Context())
	if err != nil {
		a.oidcUnavailable(w, err)
		return
	}
	state, err := newRandomToken()
	if err != nil {
		a.log.Error("oidc state", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	nonce, err := newRandomToken()
	if err != nil {
		a.log.Error("oidc nonce", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}
	verifier := oauth2.GenerateVerifier()
	put, perr := o.putFlow(r.Context(), state, oidcFlow{
		Mode:      mode,
		Nonce:     nonce,
		Verifier:  verifier,
		UserID:    userID,
		ExpiresAt: time.Now().Add(oidcFlowTTL),
	})
	if perr != nil {
		a.storageUnavailable(w, perr)
		return
	}
	if !put {
		writeTooManyOIDCFlows(w)
		return
	}
	o.setStateCookie(w, state)
	authURL := oauthCfg.AuthCodeURL(state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("nonce", nonce),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// GET /v1/auth/oidc/start（公开）：登录流程。
func (a *authState) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if a.oidc == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	okRate, rerr := a.allowRate(r.Context(), "oidc-start:ip:"+clientIP(r), oidcStartRateLimit, authRateWindow)
	if rerr != nil {
		a.storageUnavailable(w, rerr)
		return
	}
	if !okRate {
		writeRateLimited(w)
		return
	}
	a.beginOIDCFlow(w, r, oidcFlowModeLogin, 0)
}

// GET /v1/auth/oidc/link/start（Cookie 会话）：显式绑定流程。
func (a *authState) handleOIDCLinkStart(w http.ResponseWriter, r *http.Request) {
	if a.oidc == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	okRate, rerr := a.allowRate(r.Context(), "oidc-link-start:ip:"+clientIP(r), oidcStartRateLimit, authRateWindow)
	if rerr != nil {
		a.storageUnavailable(w, rerr)
		return
	}
	if !okRate {
		writeRateLimited(w)
		return
	}
	a.beginOIDCFlow(w, r, oidcFlowModeLink, si.User.ID)
}

// GET /v1/auth/oidc/callback（公开）：校验 state/nonce/PKCE，验证 ID Token，
// 登录或绑定后重定向到 /；失败重定向 /login?oidc_error=<code>。
func (a *authState) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	o := a.oidc
	if o == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	okRate, rerr := a.allowRate(r.Context(), "oidc-callback:ip:"+clientIP(r), oidcCallbackRateLimit, authRateWindow)
	if rerr != nil {
		a.storageUnavailable(w, rerr)
		return
	}
	if !okRate {
		writeRateLimited(w)
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	state := q.Get("state")
	cookie, cerr := r.Cookie(oidcStateCookieName)
	o.clearStateCookie(w)
	if state == "" || cerr != nil ||
		subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		a.auditOIDCLoginFailure(ctx, r, "", oidcErrInvalidState)
		oidcErrorRedirect(w, r, oidcErrInvalidState)
		return
	}
	flow, ferr := o.takeFlow(ctx, state)
	if ferr != nil {
		a.storageUnavailable(w, ferr)
		return
	}
	if flow == nil {
		a.auditOIDCLoginFailure(ctx, r, "", oidcErrInvalidState)
		oidcErrorRedirect(w, r, oidcErrInvalidState)
		return
	}
	if idpErr := q.Get("error"); idpErr != "" {
		a.log.Warn("oidc idp error", "error", idpErr, "description", q.Get("error_description"))
		a.auditOIDCFlowFailure(ctx, r, flow, "", oidcErrIDP)
		oidcErrorRedirect(w, r, oidcErrIDP)
		return
	}
	code := q.Get("code")
	if code == "" {
		a.auditOIDCFlowFailure(ctx, r, flow, "", oidcErrInvalidState)
		oidcErrorRedirect(w, r, oidcErrInvalidState)
		return
	}

	verifier, oauthCfg, err := o.config(ctx)
	if err != nil {
		a.oidcUnavailable(w, err)
		return
	}
	// authAt 在令牌交换/ID Token 验证之前捕获：登录与密码重置/禁用撤销并发
	// 时，会话存储据此拒绝签发（见 sharedstate.SessionStore.Create）。
	authAt := time.Now()
	ectx, cancel := context.WithTimeout(ctx, oidcExchangeTTL)
	defer cancel()
	tok, err := oauthCfg.Exchange(ectx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		a.log.Warn("oidc token exchange failed", "err", err)
		a.auditOIDCFlowFailure(ctx, r, flow, "", oidcErrTokenExchange)
		oidcErrorRedirect(w, r, oidcErrTokenExchange)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		a.auditOIDCFlowFailure(ctx, r, flow, "", oidcErrInvalidToken)
		oidcErrorRedirect(w, r, oidcErrInvalidToken)
		return
	}
	idToken, err := verifier.Verify(ectx, rawID)
	if err != nil {
		a.log.Warn("oidc id token verify failed", "err", err)
		a.auditOIDCFlowFailure(ctx, r, flow, "", oidcErrInvalidToken)
		oidcErrorRedirect(w, r, oidcErrInvalidToken)
		return
	}
	if idToken.Nonce == "" || flow.Nonce == "" ||
		subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(flow.Nonce)) != 1 {
		a.auditOIDCFlowFailure(ctx, r, flow, idToken.Issuer, oidcErrInvalidToken)
		oidcErrorRedirect(w, r, oidcErrInvalidToken)
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		a.auditOIDCFlowFailure(ctx, r, flow, idToken.Issuer, oidcErrInvalidToken)
		oidcErrorRedirect(w, r, oidcErrInvalidToken)
		return
	}
	email, err := normalizeEmail(claims.Email)
	if err != nil || !claims.EmailVerified {
		a.auditOIDCFlowFailure(ctx, r, flow, idToken.Issuer, oidcErrEmailUnverified)
		oidcErrorRedirect(w, r, oidcErrEmailUnverified)
		return
	}
	if idToken.Subject == "" {
		a.auditOIDCFlowFailure(ctx, r, flow, idToken.Issuer, oidcErrInvalidToken)
		oidcErrorRedirect(w, r, oidcErrInvalidToken)
		return
	}
	if flow.Mode == oidcFlowModeLink {
		a.finishOIDCLink(w, r, flow, idToken.Issuer, idToken.Subject, email)
		return
	}
	a.finishOIDCLogin(w, r, idToken.Issuer, idToken.Subject, email, claims.Name, authAt)
}

func displayNameForOIDC(name, email string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = deriveUsername(email)
	}
	if r := []rune(name); len(r) > 64 {
		name = string(r[:64])
	}
	return name
}

// auditOIDCLoginFailure 记录账户级失败审计（不含令牌/授权码）。
func (a *authState) auditOIDCLoginFailure(ctx context.Context, r *http.Request, issuer, reason string) {
	a.auditAccount(ctx, r, 0, "", "login.failure", "oidc", map[string]any{
		"method": "oidc",
		"issuer": issuer,
		"reason": reason,
	})
}

// auditOIDCFlowFailure 按流程类型记录登录或绑定失败审计。
func (a *authState) auditOIDCFlowFailure(ctx context.Context, r *http.Request, flow *oidcFlow, issuer, reason string) {
	if flow.Mode == oidcFlowModeLink {
		a.auditOIDCLinkFailure(ctx, r, flow.UserID, "", issuer, reason)
		return
	}
	a.auditOIDCLoginFailure(ctx, r, issuer, reason)
}

// finishOIDCLogin 解析/自动建号并签发 OIDC 会话。authAt 为 ID Token 验证开始
// 时刻（撤销竞态检查）。
func (a *authState) finishOIDCLogin(w http.ResponseWriter, r *http.Request, issuer, subject, email, name string, authAt time.Time) {
	ctx := r.Context()
	user, team, code, err := a.resolveOIDCUser(ctx, r, issuer, subject, email, name)
	if err != nil {
		a.log.Error("oidc login resolve", "err", err)
		code = oidcErrInternal
	}
	if code != "" {
		a.auditOIDCLoginFailure(ctx, r, issuer, code)
		a.log.Info("oidc login rejected", "reason", code, "issuer", issuer, "email", email)
		oidcErrorRedirect(w, r, code)
		return
	}
	if _, err := a.issueSession(ctx, w, user, store.Team{ID: team.ID}, team.Role, "oidc", authAt); err != nil {
		a.log.Error("oidc issue session", "err", err)
		a.auditOIDCLoginFailure(ctx, r, issuer, oidcErrInternal)
		oidcErrorRedirect(w, r, oidcErrInternal)
		return
	}
	_ = a.store.TouchUserLogin(ctx, user.ID, time.Now())
	a.auditAccount(ctx, r, user.ID, user.Username, "login.success", "user:"+fmt.Sprint(user.ID), map[string]any{
		"method":  "oidc",
		"issuer":  issuer,
		"team_id": team.ID,
	})
	a.log.Info("oidc login ok", "user", user.Username, "team_id", team.ID, "issuer", issuer)
	http.Redirect(w, r, "/", http.StatusFound)
}

// resolveOIDCUser 按 (issuer,subject) 解析已有身份；未绑定时按策略自动建号
// （saas 建个人团队 owner；private 加入唯一团队并使用 default_role）。
// 返回的 code 为稳定错误码（空 = 成功）。
func (a *authState) resolveOIDCUser(ctx context.Context, r *http.Request, issuer, subject, email, name string) (store.User, teamView, string, error) {
	ident, err := a.store.GetUserIdentity(ctx, issuer, subject)
	if err == nil {
		return a.oidcSessionFor(ctx, ident.UserID)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return store.User{}, teamView{}, oidcErrInternal, err
	}
	if !a.oidc.autoProvision {
		return store.User{}, teamView{}, oidcErrNotProvisioned, nil
	}
	return a.autoProvisionOIDCUser(ctx, r, issuer, subject, email, name)
}

// oidcSessionFor 读取用户与默认团队（disabled/no_team → 对应错误码）。
func (a *authState) oidcSessionFor(ctx context.Context, userID uint64) (store.User, teamView, string, error) {
	u, err := a.store.GetUserByID(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return store.User{}, teamView{}, oidcErrNotProvisioned, nil
	}
	if err != nil {
		return store.User{}, teamView{}, oidcErrInternal, err
	}
	if u.Disabled {
		return store.User{}, teamView{}, oidcErrDisabled, nil
	}
	team, err := a.pickActiveTeam(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, errTeamSuspended) {
		// 平台管理员：无可用团队时仍允许登录（platform-only 会话）。
		admin, aerr := a.store.IsPlatformAdmin(ctx, u.ID)
		if aerr != nil {
			return store.User{}, teamView{}, oidcErrInternal, aerr
		}
		if admin {
			return u, teamView{}, "", nil
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		return store.User{}, teamView{}, oidcErrNotProvisioned, nil
	}
	if errors.Is(err, errTeamSuspended) {
		return store.User{}, teamView{}, oidcErrTeamSuspended, nil
	}
	if err != nil {
		return store.User{}, teamView{}, oidcErrInternal, err
	}
	return u, team, "", nil
}

func (a *authState) autoProvisionOIDCUser(ctx context.Context, r *http.Request, issuer, subject, email, name string) (store.User, teamView, string, error) {
	// 设计：不按邮箱自动关联既有账号（防账号接管）。
	if _, err := a.store.GetUserByUsernameOrEmail(ctx, email); err == nil {
		return store.User{}, teamView{}, oidcErrAccountExists, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.User{}, teamView{}, oidcErrInternal, err
	}
	var defaultTeam store.Team
	if a.mode == ModePrivate {
		teams, err := a.store.ListTeams(ctx)
		if err != nil {
			return store.User{}, teamView{}, oidcErrInternal, err
		}
		if len(teams) != 1 {
			return store.User{}, teamView{}, oidcErrInternal,
				fmt.Errorf("oidc auto-provision: private mode requires exactly one team, got %d", len(teams))
		}
		defaultTeam = teams[0]
	}
	base := deriveUsername(email)
	display := displayNameForOIDC(name, email)
	for i := 0; i < 5; i++ {
		username := base
		if i > 0 {
			username = fmt.Sprintf("%s%d", base, i+1)
		}
		u := store.User{
			Username:      username,
			Email:         email,
			DisplayName:   display,
			EmailVerified: true,
		}
		ident := store.UserIdentity{Issuer: issuer, Subject: subject, Email: email}
		var userID, teamID uint64
		var err error
		if a.mode == ModeSaaS {
			team := store.Team{
				Slug: newTeamSlug(username, 4),
				Name: username,
				Kind: store.TeamPersonal,
			}
			userID, teamID, err = a.store.CreateOIDCUserWithTeamOwner(ctx, u, team, ident)
		} else {
			userID, err = a.store.CreateOIDCUserWithTeamMember(ctx, u, defaultTeam.ID, a.oidc.defaultRole, ident)
			teamID = defaultTeam.ID
		}
		if err == nil {
			// 账户级审计：自动建号（不含任何令牌/授权码）。
			a.auditAccount(ctx, r, userID, u.Username, "oidc.provision", "user:"+fmt.Sprint(userID), map[string]any{
				"issuer":  issuer,
				"subject": subject,
				"email":   email,
				"team_id": teamID,
			})
			a.log.Info("oidc user auto-provisioned", "user", u.Username, "team_id", teamID, "issuer", issuer)
			return a.oidcSessionFor(ctx, userID)
		}
		if !errors.Is(err, store.ErrExists) {
			return store.User{}, teamView{}, oidcErrInternal, err
		}
		// 并发冲突：身份已被另一请求绑定则直接登录同一用户。
		if got, ierr := a.store.GetUserIdentity(ctx, issuer, subject); ierr == nil {
			return a.oidcSessionFor(ctx, got.UserID)
		}
		if existing, uerr := a.store.GetUserByUsernameOrEmail(ctx, email); uerr == nil &&
			existing.Email != "" && strings.EqualFold(existing.Email, email) {
			return store.User{}, teamView{}, oidcErrAccountExists, nil
		}
		// 否则为用户名/团队 slug 冲突，换后缀重试。
	}
	return store.User{}, teamView{}, oidcErrInternal, errors.New("oidc auto-provision: username allocation failed")
}

// finishOIDCLink 把 (issuer,subject) 绑定到发起 link 流程的登录用户。
func (a *authState) finishOIDCLink(w http.ResponseWriter, r *http.Request, flow *oidcFlow, issuer, subject, email string) {
	ctx := r.Context()
	_, sess, ok, serr := a.loadSession(r)
	if serr != nil {
		a.storageUnavailable(w, serr)
		return
	}
	if !ok || sess.UserID != flow.UserID {
		a.auditOIDCLinkFailure(ctx, r, flow.UserID, "", issuer, oidcErrInvalidState)
		oidcErrorRedirect(w, r, oidcErrInvalidState)
		return
	}
	u, err := a.store.GetUserByID(ctx, sess.UserID)
	if err != nil {
		a.log.Error("oidc link: load user", "user_id", sess.UserID, "err", err)
		a.auditOIDCLinkFailure(ctx, r, sess.UserID, "", issuer, oidcErrInternal)
		oidcErrorRedirect(w, r, oidcErrInternal)
		return
	}
	if u.Disabled {
		a.auditOIDCLinkFailure(ctx, r, u.ID, u.Username, issuer, oidcErrDisabled)
		oidcErrorRedirect(w, r, oidcErrDisabled)
		return
	}
	existing, err := a.store.GetUserIdentity(ctx, issuer, subject)
	if err == nil {
		if existing.UserID == u.ID {
			a.auditOIDCLinkSuccess(ctx, r, u.ID, u.Username, issuer, subject, email, true)
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		a.auditOIDCLinkFailure(ctx, r, u.ID, u.Username, issuer, oidcErrLinkConflict)
		oidcErrorRedirect(w, r, oidcErrLinkConflict)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		a.log.Error("oidc link: get identity", "err", err)
		a.auditOIDCLinkFailure(ctx, r, u.ID, u.Username, issuer, oidcErrInternal)
		oidcErrorRedirect(w, r, oidcErrInternal)
		return
	}
	if byUser, err := a.store.GetUserIdentityByUser(ctx, u.ID, issuer); err == nil {
		a.log.Info("oidc link: user already bound to another subject", "user_id", u.ID, "subject", byUser.Subject)
		a.auditOIDCLinkFailure(ctx, r, u.ID, u.Username, issuer, oidcErrLinkConflict)
		oidcErrorRedirect(w, r, oidcErrLinkConflict)
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		a.log.Error("oidc link: get identity by user", "err", err)
		a.auditOIDCLinkFailure(ctx, r, u.ID, u.Username, issuer, oidcErrInternal)
		oidcErrorRedirect(w, r, oidcErrInternal)
		return
	}
	err = a.store.CreateUserIdentity(ctx, store.UserIdentity{
		Issuer: issuer, Subject: subject, UserID: u.ID, Email: email,
	})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			a.auditOIDCLinkFailure(ctx, r, u.ID, u.Username, issuer, oidcErrLinkConflict)
			oidcErrorRedirect(w, r, oidcErrLinkConflict)
			return
		}
		a.log.Error("oidc link: create identity", "user_id", u.ID, "err", err)
		a.auditOIDCLinkFailure(ctx, r, u.ID, u.Username, issuer, oidcErrInternal)
		oidcErrorRedirect(w, r, oidcErrInternal)
		return
	}
	a.auditOIDCLinkSuccess(ctx, r, u.ID, u.Username, issuer, subject, email, false)
	a.log.Info("oidc identity linked", "user", u.Username, "issuer", issuer)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (a *authState) auditOIDCLinkSuccess(ctx context.Context, r *http.Request, userID uint64, username, issuer, subject, email string, idempotent bool) {
	a.auditAccount(ctx, r, userID, username, "oidc.link.success", "user:"+fmt.Sprint(userID), map[string]any{
		"issuer":     issuer,
		"subject":    subject,
		"email":      email,
		"idempotent": idempotent,
	})
}

func (a *authState) auditOIDCLinkFailure(ctx context.Context, r *http.Request, userID uint64, username, issuer, reason string) {
	a.auditAccount(ctx, r, userID, username, "oidc.link.failure", "oidc", map[string]any{
		"issuer": issuer,
		"reason": reason,
	})
}
