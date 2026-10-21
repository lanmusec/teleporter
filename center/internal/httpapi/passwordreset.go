package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// registerPasswordResetRoutes 注册邮件找回（公开端点；仅 saas + 邮件 + 链接
// 基址就绪时实际发信，否则保持恒 202 不泄露部署/账号状态）。
func registerPasswordResetRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	mux.HandleFunc("POST /v1/auth/password/forgot", func(w http.ResponseWriter, r *http.Request) {
		// 恒 202：无论邮箱是否存在/是否已注册/部署是否开放，均不泄露。
		if !a.resetEnabled() {
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
			return
		}
		okRate, rerr := a.allowRate(r.Context(), "forgot:ip:"+clientIP(r), forgotRateLimit, authRateWindow)
		if rerr != nil {
			a.storageUnavailable(w, rerr)
			return
		}
		if !okRate {
			writeRateLimited(w)
			return
		}
		var req struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
			return
		}
		email, err := normalizeEmail(req.Email)
		if err == nil {
			ctx := r.Context()
			u, gerr := a.store.GetUserByUsernameOrEmail(ctx, email)
			if gerr == nil && u.Email != "" && strings.EqualFold(u.Email, email) && u.EmailVerified && !u.Disabled {
				a.sendPasswordReset(ctx, u)
			}
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
	})

	mux.HandleFunc("POST /v1/auth/password/reset", func(w http.ResponseWriter, r *http.Request) {
		if !a.resetEnabled() {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		okRate, rerr := a.allowRate(r.Context(), "reset:ip:"+clientIP(r), resetRateLimit, authRateWindow)
		if rerr != nil {
			a.storageUnavailable(w, rerr)
			return
		}
		if !okRate {
			writeRateLimited(w)
			return
		}
		var req struct {
			Token       string `json:"token"`
			NewPassword string `json:"new_password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if strings.TrimSpace(req.Token) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token", "message": "重置链接无效或已过期"})
			return
		}
		if len(req.NewPassword) < 8 || len(req.NewPassword) > 72 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password", "message": "密码长度需在 8–72 字节"})
			return
		}
		ctx := r.Context()
		sum := sha256.Sum256([]byte(strings.TrimSpace(req.Token)))
		uid, err := a.store.ConsumeUserToken(ctx, store.UserTokenResetPassword, sum[:], time.Now())
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token", "message": "重置链接无效或已过期"})
				return
			}
			storeErr(w, log, "consume reset token", err)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			return
		}
		if err := a.store.SetUserPasswordHash(ctx, uid, string(hash)); err != nil {
			storeErr(w, log, "reset password", err)
			return
		}
		if err := a.store.SetUserMustChangePassword(ctx, uid, false); err != nil {
			log.Warn("reset password: clear must_change_password", "user_id", uid, "err", err)
		}
		// 撤销全部会话 + 全部 API Token + 全部用户令牌（单次链接不可复用）。
		// 会话存储故障不得跳过 API Token/用户令牌撤销（Redis 故障期间旧凭据
		// 仍须失效）；全部回收完成后若有会话撤销错误，再返回 503。
		sessionErr := a.revokeUserSessions(ctx, uid, "")
		if sessionErr != nil {
			log.Error("reset password: revoke sessions", "user_id", uid, "err", sessionErr)
		}
		if n, err := a.store.DeleteAPITokensForUser(ctx, uid); err != nil {
			log.Warn("reset password: revoke api tokens", "user_id", uid, "err", err)
		} else if n > 0 {
			log.Info("api tokens revoked on password reset", "user_id", uid, "count", n)
		}
		for _, kind := range []store.UserTokenKind{store.UserTokenVerifyEmail, store.UserTokenResetPassword} {
			if err := a.store.DeleteUserTokens(ctx, uid, kind); err != nil {
				log.Warn("reset password: delete user tokens", "user_id", uid, "kind", kind, "err", err)
			}
		}
		if sessionErr != nil {
			a.storageUnavailable(w, sessionErr)
			return
		}
		username := ""
		if u, err := a.store.GetUserByID(ctx, uid); err == nil {
			username = u.Username
		}
		a.auditAccount(ctx, r, uid, username, "password.reset", fmt.Sprintf("user:%d", uid), nil)
		log.Info("password reset via email", "user_id", uid, "ip", clientIP(r))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
}

// resetEmailTimeout 限制异步发信时长；SMTP 自身另有拨号/读写超时。
const resetEmailTimeout = 30 * time.Second

// maxConcurrentMailSends 限制同时进行的异步发信数。Go 无法强制杀死一个
// 不返回的 injected SendMail；有界槽位保证即使实现永久挂起，残留的 goroutine
// 也不会随请求数增长（生产 SMTP 会响应 context 取消，不会占用槽位）。
const maxConcurrentMailSends = 4

// sendPasswordReset 生成 32B 单次重置令牌（sha256 存库，TTL 1h）。
// 令牌同步落库（测试可立即检视），邮件异步发送：未知邮箱与已注册邮箱的
// 响应耗时一致，避免账号枚举。
func (a *authState) sendPasswordReset(ctx context.Context, u store.User) {
	raw, err := newRandomToken()
	if err != nil {
		a.log.Error("generate reset token", "err", err)
		return
	}
	sum := sha256.Sum256([]byte(raw))
	if err := a.store.CreateUserToken(ctx, store.UserToken{
		UserID:    u.ID,
		Kind:      store.UserTokenResetPassword,
		ExpiresAt: time.Now().Add(resetTokenTTL),
	}, sum[:]); err != nil {
		a.log.Error("store reset token", "user_id", u.ID, "err", err)
		return
	}
	a.dispatchPasswordResetEmail(u, raw)
}

// dispatchPasswordResetEmail 在独立 goroutine 中发信（不引用请求上下文，
// 请求返回后取消不会中断发送），并以 context 超时兜底。并发发信数有界；
// 发送实现必须尊重 ctx（真实 SMTP 通过关闭连接响应取消）。
func (a *authState) dispatchPasswordResetEmail(u store.User, raw string) {
	link := a.publicBaseURL + "/reset#" + raw
	body := "请点击以下链接重置你的 teleporter 账号密码（1 小时内有效，仅可使用一次）：\n\n" +
		link + "\n\n如果这不是你本人的操作，请忽略本邮件。\n"
	subject := "重置你的 teleporter 账号密码"
	select {
	case a.mailSlots <- struct{}{}:
	default:
		a.log.Error("reset email dropped: too many concurrent sends", "user_id", u.ID)
		return
	}
	go func() {
		defer func() { <-a.mailSlots }()
		defer func() {
			if p := recover(); p != nil {
				a.log.Error("send reset email panic", "user_id", u.ID, "panic", p)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), resetEmailTimeout)
		defer cancel()
		if err := a.deliver(ctx, u.Email, subject, body); err != nil {
			a.log.Error("send reset email", "user_id", u.ID, "err", err)
		}
	}()
}
