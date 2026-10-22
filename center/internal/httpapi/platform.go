package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// T4-A1 平台运营 API：平台权限与租户角色完全分离。
//
// 模式边界：仅 saas 暴露，private 一律 404（认证中间件在鉴权前拦截）。
// 认证：仅 Cookie 会话（Bearer 在中间件返回 401）；平台管理员必须启用 TOTP，
// 且除 step-up 外的所有端点要求 15 分钟内的 step-up —— 由签名 HttpOnly
// Cookie（tcenter_platform_stepup，绑定会话 token）承载，不依赖进程内存。
// 所有写操作落 scope=platform 审计；不提供 impersonation。

const platformPageMax = 200

func isPlatformPath(p string) bool {
	return p == "/v1/platform" || strings.HasPrefix(p, "/v1/platform/")
}

// requirePlatform 是平台路由中间件。stepUp=true 时额外要求有效的平台
// step-up 签名 Cookie（POST /v1/platform/step-up 自身传 false）。
func (a *authState) requirePlatform(stepUp bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.mode != ModeSaaS {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		si, ok := sessionFrom(r)
		if !ok || si.Token == "" {
			// 仅 Cookie 会话；API Token Bearer 在认证中间件阶段已被拒绝。
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		admin, err := a.store.IsPlatformAdmin(r.Context(), si.User.ID)
		if err != nil {
			storeErr(w, a.log, "check platform admin", err)
			return
		}
		if !admin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if !si.User.TOTPEnabled {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "platform_mfa_required",
				"message": "平台管理员须先启用 TOTP",
			})
			return
		}
		if stepUp {
			// 无状态 step-up：签名 Cookie 绑定 user_id + 过期 + 当前会话 token
			// 的 sha256。HA 下共享 platform_stepup_secret 即跨实例有效。
			if !a.verifyPlatformStepUp(r, si.User.ID, si.Token, time.Now()) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "step_up_required",
					"message": "需要重新进行平台二次验证",
				})
				return
			}
		}
		next(w, r)
	}
}

// registerPlatformRoutes 注册 /v1/platform/**（私有一律 404）。
func registerPlatformRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	// step-up 是唯一无需既有 step-up 的平台端点（仍需平台管理员 + TOTP）。
	mux.HandleFunc("POST /v1/platform/step-up", a.requirePlatform(false, a.handlePlatformStepUp))

	mux.HandleFunc("GET /v1/platform/overview", a.requirePlatform(true, func(w http.ResponseWriter, r *http.Request) {
		users, err := a.store.ListUsers(r.Context())
		if err != nil {
			storeErr(w, log, "platform overview users", err)
			return
		}
		teams, err := a.store.ListTeams(r.Context())
		if err != nil {
			storeErr(w, log, "platform overview teams", err)
			return
		}
		networks, err := a.store.ListNetworks(r.Context())
		if err != nil {
			storeErr(w, log, "platform overview networks", err)
			return
		}
		nodes, err := a.store.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "platform overview nodes", err)
			return
		}
		admins, err := a.store.ListPlatformAdmins(r.Context())
		if err != nil {
			storeErr(w, log, "platform overview admins", err)
			return
		}
		suspended := 0
		for _, t := range teams {
			if t.Suspended() {
				suspended++
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"users":           len(users),
			"teams":           len(teams),
			"networks":        len(networks),
			"nodes":           len(nodes),
			"suspended_teams": suspended,
			"platform_admins": len(admins),
		})
	}))

	mux.HandleFunc("GET /v1/platform/users", a.requirePlatform(true, a.handlePlatformUserList))
	mux.HandleFunc("GET /v1/platform/users/{id}", a.requirePlatform(true, a.handlePlatformUserDetail))
	mux.HandleFunc("PUT /v1/platform/users/{id}/disabled", a.requirePlatform(true, a.handlePlatformUserDisabled))
	mux.HandleFunc("POST /v1/platform/users/{id}/sessions/revoke", a.requirePlatform(true, a.handlePlatformUserSessionsRevoke))
	mux.HandleFunc("POST /v1/platform/users/{id}/password-reset", a.requirePlatform(true, a.handlePlatformUserPasswordReset))

	mux.HandleFunc("GET /v1/platform/teams", a.requirePlatform(true, a.handlePlatformTeamList))
	mux.HandleFunc("GET /v1/platform/teams/{id}", a.requirePlatform(true, a.handlePlatformTeamDetail))
	mux.HandleFunc("PUT /v1/platform/teams/{id}/suspended", a.requirePlatform(true, a.handlePlatformTeamSuspended))
	mux.HandleFunc("POST /v1/platform/teams/{id}/transfer-owner", a.requirePlatform(true, a.handlePlatformTeamTransferOwner))
	mux.HandleFunc("POST /v1/platform/teams/{id}/revoke-nodes", a.requirePlatform(true, a.handlePlatformTeamRevokeNodes))

	mux.HandleFunc("GET /v1/platform/audit", a.requirePlatform(true, a.handlePlatformAudit))
	mux.HandleFunc("GET /v1/platform/audit/export", a.requirePlatform(true, a.handlePlatformAuditExport))

	mux.HandleFunc("GET /v1/platform/relays/config", a.requirePlatform(true, func(w http.ResponseWriter, r *http.Request) {
		rc, err := a.store.GetRelayConfig(r.Context())
		if err != nil {
			storeErr(w, log, "get platform relay config", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": rc})
	}))
	mux.HandleFunc("PUT /v1/platform/relays/config", a.requirePlatform(true, func(w http.ResponseWriter, r *http.Request) {
		var rc store.RelayConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&rc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := validateRelayConfig(rc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := a.store.UpdateRelayConfig(r.Context(), rc); err != nil {
			storeErr(w, log, "update platform relay config", err)
			return
		}
		a.auditPlatform(r, "platform.relay_config.update", "relay-config", map[string]any{
			"region": rc.Region, "max_reservations": rc.MaxReservations,
			"circuit_duration_sec": rc.CircuitDurationSec, "circuit_data_bytes": rc.CircuitDataBytes,
		})
		writeJSON(w, http.StatusOK, map[string]any{"config": rc})
	}))

	mux.HandleFunc("GET /v1/platform/admins", a.requirePlatform(true, a.handlePlatformAdminList))
	mux.HandleFunc("POST /v1/platform/admins", a.requirePlatform(true, a.handlePlatformAdminGrant))
	mux.HandleFunc("DELETE /v1/platform/admins/{user_id}", a.requirePlatform(true, a.handlePlatformAdminRevoke))
}

// —— step-up ——

func (a *authState) handlePlatformStepUp(w http.ResponseWriter, r *http.Request) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		TOTP         string `json:"totp"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	locked, lerr := a.userLocked(r.Context(), si.User.ID)
	if lerr != nil {
		a.storageUnavailable(w, lerr)
		return
	}
	if locked {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "locked", "message": "尝试次数过多，请稍后重试"})
		return
	}
	now := time.Now()
	okFactor := req.TOTP != "" && totpValidate(si.User.TOTPSecret, req.TOTP, now)
	if !okFactor && req.RecoveryCode != "" {
		sum := sha256.Sum256([]byte(normalizeRecoveryCode(req.RecoveryCode)))
		if err := a.store.ConsumeRecoveryCode(r.Context(), si.User.ID, sum[:], now); err == nil {
			okFactor = true
		}
	}
	if !okFactor {
		if err := a.recordFailure(r.Context(), "user:"+fmt.Sprint(si.User.ID)); err != nil {
			a.storageUnavailable(w, err)
			return
		}
		if err := a.recordFailure(r.Context(), "ip:"+clientIP(r)); err != nil {
			a.storageUnavailable(w, err)
			return
		}
		a.auditPlatform(r, "platform.step_up_failure", auditTargetUser(si.User.ID),
			map[string]any{"reason": "invalid_factor"})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_totp", "message": "动态验证码或恢复码不正确"})
		return
	}
	expires := a.setPlatformStepUpCookie(w, si.User.ID, si.Token, now)
	if err := a.resetFailures(r.Context(), "user:"+fmt.Sprint(si.User.ID), "ip:"+clientIP(r)); err != nil {
		a.storageUnavailable(w, err)
		return
	}
	a.auditPlatform(r, "platform.step_up", auditTargetUser(si.User.ID), nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"verified_at": now.UTC(),
		"expires_at":  expires.UTC(),
	})
}

// —— 用户 ——

type platformUserView struct {
	ID                 uint64     `json:"id"`
	Username           string     `json:"username"`
	Email              string     `json:"email"`
	EmailVerified      bool       `json:"email_verified"`
	Disabled           bool       `json:"disabled"`
	MustChangePassword bool       `json:"must_change_password"`
	TOTPEnabled        bool       `json:"totp_enabled"`
	PlatformAdmin      bool       `json:"platform_admin"`
	CreatedAt          time.Time  `json:"created_at"`
	LastLoginAt        *time.Time `json:"last_login_at"`
}

func platformUser(u store.User, isAdmin bool) platformUserView {
	v := platformUserView{
		ID: u.ID, Username: u.Username, Email: u.Email,
		EmailVerified: u.EmailVerified, Disabled: u.Disabled,
		MustChangePassword: u.MustChangePassword, TOTPEnabled: u.TOTPEnabled,
		PlatformAdmin: isAdmin, CreatedAt: u.CreatedAt,
	}
	if !u.LastLoginAt.IsZero() {
		t := u.LastLoginAt
		v.LastLoginAt = &t
	}
	return v
}

// platformAdminSet 返回全部平台管理员 user id 集合（列表视图一次查询）。
func (a *authState) platformAdminSet(r *http.Request) (map[uint64]bool, error) {
	admins, err := a.store.ListPlatformAdmins(r.Context())
	if err != nil {
		return nil, err
	}
	set := make(map[uint64]bool, len(admins))
	for _, ad := range admins {
		set[ad.UserID] = true
	}
	return set, nil
}

func parsePage(r *http.Request) (limit, offset int, ok bool) {
	limit = 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return 0, 0, false
		}
		if n > platformPageMax {
			n = platformPageMax
		}
		limit = n
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

func pageBounds(total, limit, offset int) (int, int) {
	if offset >= total {
		return total, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return offset, end
}

func (a *authState) handlePlatformUserList(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := parsePage(r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid limit/offset"})
		return
	}
	users, err := a.store.ListUsers(r.Context())
	if err != nil {
		storeErr(w, a.log, "platform list users", err)
		return
	}
	admins, err := a.platformAdminSet(r)
	if err != nil {
		storeErr(w, a.log, "platform list admins", err)
		return
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	matched := make([]store.User, 0, len(users))
	for _, u := range users {
		if query != "" &&
			!strings.Contains(strings.ToLower(u.Username), query) &&
			!strings.Contains(strings.ToLower(u.Email), query) {
			continue
		}
		matched = append(matched, u)
	}
	start, end := pageBounds(len(matched), limit, offset)
	out := make([]platformUserView, 0, end-start)
	for _, u := range matched[start:end] {
		out = append(out, platformUser(u, admins[u.ID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out, "total": len(matched)})
}

type platformTeamRefView struct {
	ID           uint64         `json:"id"`
	Name         string         `json:"name"`
	Kind         store.TeamKind `json:"kind"`
	Role         store.TeamRole `json:"role"`
	Suspended    bool           `json:"suspended"`
	NetworkCount int            `json:"network_count"`
	MemberCount  int            `json:"member_count"`
}

func (a *authState) handlePlatformUserDetail(w http.ResponseWriter, r *http.Request) {
	uid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || uid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	u, err := a.store.GetUserByID(r.Context(), uid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform get user", err)
		return
	}
	isAdmin, err := a.store.IsPlatformAdmin(r.Context(), uid)
	if err != nil {
		storeErr(w, a.log, "platform check admin", err)
		return
	}
	teams, err := a.store.ListTeamsForUser(r.Context(), uid)
	if err != nil {
		storeErr(w, a.log, "platform user teams", err)
		return
	}
	refs := make([]platformTeamRefView, 0, len(teams))
	for _, t := range teams {
		m, err := a.store.GetTeamMember(r.Context(), t.ID, uid)
		if err != nil {
			continue
		}
		nets, err := a.store.ListNetworksByTeam(r.Context(), t.ID)
		if err != nil {
			storeErr(w, a.log, "platform user team networks", err)
			return
		}
		members, err := a.store.CountTeamMembers(r.Context(), t.ID)
		if err != nil {
			storeErr(w, a.log, "platform user team members", err)
			return
		}
		refs = append(refs, platformTeamRefView{
			ID: t.ID, Name: t.Name, Kind: t.Kind, Role: m.Role,
			Suspended: t.Suspended(), NetworkCount: len(nets), MemberCount: members,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":           platformUser(u, isAdmin),
		"teams":          refs,
		"platform_admin": isAdmin,
	})
}

func (a *authState) handlePlatformUserDisabled(w http.ResponseWriter, r *http.Request) {
	uid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || uid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	var req struct {
		Disabled *bool  `json:"disabled"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Disabled == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "disabled: required"})
		return
	}
	si, _ := sessionFrom(r)
	target, err := a.store.GetUserByID(r.Context(), uid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform get user", err)
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if *req.Disabled {
		if uid == si.User.ID {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "self_protected", "message": "平台管理员不可禁用自身"})
			return
		}
		isAdmin, err := a.store.IsPlatformAdmin(r.Context(), uid)
		if err != nil {
			storeErr(w, a.log, "platform check admin", err)
			return
		}
		if isAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "platform_admin_protected",
				"message": "平台管理员不可被禁用（须先撤销平台权限）",
			})
			return
		}
		err = a.store.DisableUserIfNotOwner(r.Context(), uid)
		switch {
		case errors.Is(err, store.ErrOwnerImmutable):
			owned := a.ownedTeamIDs(r.Context(), uid)
			msg := "目标用户仍是团队 owner：请先移交团队所有权，或改为停用团队"
			if len(owned) > 0 {
				msg = fmt.Sprintf("目标用户仍是团队 owner（团队 %s）：请先通过平台移交所有权，或改为停用团队",
					joinTeamIDs(owned))
			}
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":          "owner_teams_require_transfer",
				"message":        msg,
				"owned_team_ids": owned,
			})
			return
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		case err != nil:
			storeErr(w, a.log, "platform disable user", err)
			return
		}
		// 撤销在线凭据：会话 / API Token / 其创建的 enroll token 与邀请。
		if err := a.revokeUserSessions(r.Context(), uid, ""); err != nil {
			a.log.Warn("platform disable: revoke sessions", "user_id", uid, "err", err)
		}
		if n, err := a.store.DeleteAPITokensForUser(r.Context(), uid); err != nil {
			a.log.Warn("platform disable: revoke api tokens", "user_id", uid, "err", err)
		} else if n > 0 {
			a.log.Info("platform disable: api tokens revoked", "user_id", uid, "count", n)
		}
		teams, err := a.store.ListTeamsForUser(r.Context(), uid)
		if err != nil {
			a.log.Warn("platform disable: list teams", "user_id", uid, "err", err)
		}
		for _, t := range teams {
			if n, err := a.store.DeleteTokensCreatedBy(r.Context(), t.ID, uid); err != nil {
				a.log.Warn("platform disable: revoke enroll tokens", "team_id", t.ID, "user_id", uid, "err", err)
			} else if n > 0 {
				a.log.Info("platform disable: enroll tokens revoked", "team_id", t.ID, "user_id", uid, "count", n)
			}
			if _, err := a.store.DeleteTeamInvitesCreatedBy(r.Context(), t.ID, uid); err != nil {
				a.log.Warn("platform disable: revoke invites", "team_id", t.ID, "user_id", uid, "err", err)
			}
		}
		a.auditPlatform(r, "platform.user.disable", auditTargetUser(uid), map[string]any{
			"username": target.Username, "reason": reason,
		})
	} else {
		if err := a.store.SetUserDisabled(r.Context(), uid, false); err != nil {
			storeErr(w, a.log, "platform enable user", err)
			return
		}
		a.auditPlatform(r, "platform.user.enable", auditTargetUser(uid), map[string]any{
			"username": target.Username, "reason": reason,
		})
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ownedTeamIDs 返回用户仍是 owner 的团队 ID（平台禁用提示/审计用）。
func (a *authState) ownedTeamIDs(ctx context.Context, userID uint64) []uint64 {
	ids := []uint64{}
	teams, err := a.store.ListTeamsForUser(ctx, userID)
	if err != nil {
		return ids
	}
	for _, t := range teams {
		m, err := a.store.GetTeamMember(ctx, t.ID, userID)
		if err == nil && m.Role == store.RoleOwner {
			ids = append(ids, t.ID)
		}
	}
	return ids
}

// joinTeamIDs 把团队 ID 列表格式化为 "#1, #2"（错误提示用）。
func joinTeamIDs(ids []uint64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, "#"+strconv.FormatUint(id, 10))
	}
	return strings.Join(parts, ", ")
}

func (a *authState) handlePlatformUserSessionsRevoke(w http.ResponseWriter, r *http.Request) {
	uid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || uid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if _, err := a.store.GetUserByID(r.Context(), uid); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		storeErr(w, a.log, "platform get user", err)
		return
	}
	if err := a.revokeUserSessions(r.Context(), uid, ""); err != nil {
		a.storageUnavailable(w, err)
		return
	}
	a.auditPlatform(r, "platform.user.sessions_revoke", auditTargetUser(uid), nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *authState) handlePlatformUserPasswordReset(w http.ResponseWriter, r *http.Request) {
	uid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || uid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	// 恒 202（不泄露邮件通道/账号状态）；仅对可找回账号发信。
	if u, err := a.store.GetUserByID(r.Context(), uid); err == nil {
		if !u.Disabled && u.Email != "" && u.EmailVerified && a.resetEnabled() {
			a.sendPasswordReset(r.Context(), u)
		}
		a.auditPlatform(r, "platform.user.password_reset_request", auditTargetUser(uid), nil)
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "pending"})
}

// —— 团队 ——

type platformTeamView struct {
	ID              uint64         `json:"id"`
	Name            string         `json:"name"`
	Slug            string         `json:"slug"`
	Kind            store.TeamKind `json:"kind"`
	Suspended       bool           `json:"suspended"`
	SuspendedAt     *time.Time     `json:"suspended_at"`
	SuspendedReason string         `json:"suspended_reason"`
	MemberCount     int            `json:"member_count"`
	NetworkCount    int            `json:"network_count"`
	OwnerUsername   string         `json:"owner_username"`
}

// platformTeamViews 批量组装团队视图（owner 用户名、成员/网络计数）。
func (a *authState) platformTeamViews(r *http.Request, teams []store.Team) ([]platformTeamView, error) {
	owners, err := a.store.ListTeamOwners(r.Context())
	if err != nil {
		return nil, err
	}
	ownerByTeam := make(map[uint64]uint64, len(owners))
	for _, o := range owners {
		ownerByTeam[o.TeamID] = o.UserID
	}
	networks, err := a.store.ListNetworks(r.Context())
	if err != nil {
		return nil, err
	}
	netCount := make(map[uint64]int)
	for _, n := range networks {
		netCount[n.TeamID]++
	}
	out := make([]platformTeamView, 0, len(teams))
	for _, t := range teams {
		members, err := a.store.CountTeamMembers(r.Context(), t.ID)
		if err != nil {
			return nil, err
		}
		owner := ""
		if oid := ownerByTeam[t.ID]; oid != 0 {
			if u, err := a.store.GetUserByID(r.Context(), oid); err == nil {
				owner = u.Username
			}
		}
		out = append(out, platformTeamView{
			ID: t.ID, Name: t.Name, Slug: t.Slug, Kind: t.Kind,
			Suspended: t.Suspended(), SuspendedAt: t.SuspendedAt,
			SuspendedReason: t.SuspendedReason,
			MemberCount:     members, NetworkCount: netCount[t.ID], OwnerUsername: owner,
		})
	}
	return out, nil
}

func (a *authState) handlePlatformTeamList(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := parsePage(r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid limit/offset"})
		return
	}
	var suspendedFilter *bool
	if raw := r.URL.Query().Get("suspended"); raw != "" {
		var b bool
		switch strings.ToLower(raw) {
		case "true", "1":
			b = true
		case "false", "0":
			b = false
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid suspended"})
			return
		}
		suspendedFilter = &b
	}
	teams, err := a.store.ListTeams(r.Context())
	if err != nil {
		storeErr(w, a.log, "platform list teams", err)
		return
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	matched := make([]store.Team, 0, len(teams))
	for _, t := range teams {
		if query != "" &&
			!strings.Contains(strings.ToLower(t.Name), query) &&
			!strings.Contains(strings.ToLower(t.Slug), query) {
			continue
		}
		if suspendedFilter != nil && t.Suspended() != *suspendedFilter {
			continue
		}
		matched = append(matched, t)
	}
	views, err := a.platformTeamViews(r, matched)
	if err != nil {
		storeErr(w, a.log, "platform team views", err)
		return
	}
	start, end := pageBounds(len(views), limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{"teams": views[start:end], "total": len(views)})
}

type platformMemberView struct {
	UserID   uint64         `json:"user_id"`
	Username string         `json:"username"`
	Email    string         `json:"email"`
	Role     store.TeamRole `json:"role"`
	JoinedAt time.Time      `json:"joined_at"`
	Disabled bool           `json:"disabled"`
}

func (a *authState) handlePlatformTeamDetail(w http.ResponseWriter, r *http.Request) {
	tid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || tid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	a.writePlatformTeamDetail(w, r, tid)
}

// writePlatformTeamDetail 输出团队详情（平台视角）：团队视图 + 成员 + 网络。
func (a *authState) writePlatformTeamDetail(w http.ResponseWriter, r *http.Request, tid uint64) {
	team, err := a.store.GetTeam(r.Context(), tid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform get team", err)
		return
	}
	views, err := a.platformTeamViews(r, []store.Team{team})
	if err != nil {
		storeErr(w, a.log, "platform team view", err)
		return
	}
	members, err := a.store.ListTeamMembers(r.Context(), tid)
	if err != nil {
		storeErr(w, a.log, "platform team members", err)
		return
	}
	memberViews := make([]platformMemberView, 0, len(members))
	for _, m := range members {
		u, err := a.store.GetUserByID(r.Context(), m.UserID)
		if err != nil {
			continue
		}
		memberViews = append(memberViews, platformMemberView{
			UserID: u.ID, Username: u.Username, Email: u.Email,
			Role: m.Role, JoinedAt: m.JoinedAt, Disabled: u.Disabled,
		})
	}
	networks, err := a.store.ListNetworksByTeam(r.Context(), tid)
	if err != nil {
		storeErr(w, a.log, "platform team networks", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"team":     views[0],
		"members":  memberViews,
		"networks": networks,
	})
}

// handlePlatformTeamTransferOwner 平台侧移交团队 owner（platform admin +
// step-up）：目标须为团队成员且未禁用。用于先移交、再禁用原 owner 的处置。
func (a *authState) handlePlatformTeamTransferOwner(w http.ResponseWriter, r *http.Request) {
	tid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || tid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	var req struct {
		UserID uint64 `json:"user_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.UserID == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id: required"})
		return
	}
	team, err := a.store.GetTeam(r.Context(), tid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform get team", err)
		return
	}
	// 预检给出明确错误；store.TransferTeamOwner 在事务/锁内再次原子校验。
	if _, err := a.store.GetTeamMember(r.Context(), tid, req.UserID); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "member not found"})
		return
	} else if err != nil {
		storeErr(w, a.log, "platform get team member", err)
		return
	}
	switch err := a.store.TransferTeamOwner(r.Context(), tid, req.UserID); {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "member not found"})
		return
	case errors.Is(err, store.ErrUserDisabled):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_disabled", "message": "目标成员已被禁用"})
		return
	case err != nil:
		storeErr(w, a.log, "platform transfer team owner", err)
		return
	}
	a.auditPlatform(r, "platform.team.transfer_owner", fmt.Sprintf("team:%d", tid), map[string]any{
		"team_id": tid, "name": team.Name, "new_owner_user_id": req.UserID,
	})
	a.writePlatformTeamDetail(w, r, tid)
}

// handlePlatformTeamRevokeNodes 显式硬处置：删除团队全部节点/路由/known_peers/
// enroll token/节点配置并递增 revision，使网关重新入网须新 token。
func (a *authState) handlePlatformTeamRevokeNodes(w http.ResponseWriter, r *http.Request) {
	tid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || tid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	team, err := a.store.GetTeam(r.Context(), tid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform get team", err)
		return
	}
	revoked, err := a.store.RevokeTeamNodes(r.Context(), tid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform revoke team nodes", err)
		return
	}
	a.auditPlatform(r, "platform.team.revoke_nodes", fmt.Sprintf("team:%d", tid), map[string]any{
		"team_id": tid, "name": team.Name, "revoked_nodes": revoked,
	})
	a.log.Info("platform revoked team nodes", "team_id", tid, "nodes", revoked, "actor", userOf(r))
	writeJSON(w, http.StatusOK, map[string]any{"revoked": revoked})
}

func (a *authState) handlePlatformTeamSuspended(w http.ResponseWriter, r *http.Request) {
	tid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || tid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	var req struct {
		Suspended *bool  `json:"suspended"`
		Reason    string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Suspended == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "suspended: required"})
		return
	}
	team, err := a.store.GetTeam(r.Context(), tid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform get team", err)
		return
	}
	si, _ := sessionFrom(r)
	reason := strings.TrimSpace(req.Reason)
	if *req.Suspended {
		if err := a.store.SetTeamSuspended(r.Context(), tid, true, reason, si.User.ID, time.Now().UTC()); err != nil {
			storeErr(w, a.log, "platform suspend team", err)
			return
		}
		// 控制面处置：撤销 active_team 会话、团队 API Token、enroll token 与
		// 全部邀请（含未用），确保停用后无法再消耗令牌入网。
		if err := a.revokeAllTeamSessions(r.Context(), tid); err != nil {
			a.log.Warn("platform suspend: revoke sessions", "team_id", tid, "err", err)
		}
		if n, err := a.store.DeleteTokensForTeam(r.Context(), tid); err != nil {
			a.log.Warn("platform suspend: revoke enroll tokens", "team_id", tid, "err", err)
		} else if n > 0 {
			a.log.Info("platform suspend: enroll tokens revoked", "team_id", tid, "count", n)
		}
		if n, err := a.store.DeleteAPITokensForTeam(r.Context(), tid); err != nil {
			a.log.Warn("platform suspend: revoke api tokens", "team_id", tid, "err", err)
		} else if n > 0 {
			a.log.Info("platform suspend: api tokens revoked", "team_id", tid, "count", n)
		}
		if n, err := a.store.DeleteTeamInvites(r.Context(), tid); err != nil {
			a.log.Warn("platform suspend: revoke invites", "team_id", tid, "err", err)
		} else if n > 0 {
			a.log.Info("platform suspend: invites revoked", "team_id", tid, "count", n)
		}
		a.auditPlatform(r, "platform.team.suspend", fmt.Sprintf("team:%d", tid), map[string]any{
			"team_id": tid, "name": team.Name, "reason": reason,
		})
	} else {
		if err := a.store.SetTeamSuspended(r.Context(), tid, false, "", 0, time.Time{}); err != nil {
			storeErr(w, a.log, "platform resume team", err)
			return
		}
		a.auditPlatform(r, "platform.team.resume", fmt.Sprintf("team:%d", tid), map[string]any{
			"team_id": tid, "name": team.Name, "reason": reason,
		})
	}
	updated, err := a.store.GetTeam(r.Context(), tid)
	if err != nil {
		storeErr(w, a.log, "platform reload team", err)
		return
	}
	views, err := a.platformTeamViews(r, []store.Team{updated})
	if err != nil {
		storeErr(w, a.log, "platform team view", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"team": views[0]})
}

// —— 审计 ——

func (a *authState) handlePlatformAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f store.AuditFilter
	if raw := q.Get("scope"); raw != "" {
		switch raw {
		case "team", "account", "platform":
			f.Scope = raw
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scope"})
			return
		}
	}
	if raw := q.Get("team_id"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team_id"})
			return
		}
		f.TeamID = n
	}
	f.Actor = strings.TrimSpace(q.Get("actor"))
	f.Action = strings.TrimSpace(q.Get("action"))
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid limit"})
			return
		}
		f.Limit = n
	}
	if raw := q.Get("before_id"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid before_id"})
			return
		}
		f.BeforeID = n
	}
	events, err := a.store.ListAudit(r.Context(), f)
	if err != nil {
		storeErr(w, a.log, "platform list audit", err)
		return
	}
	out := make([]auditEventView, 0, len(events))
	for _, ev := range events {
		out = append(out, viewAuditEvent(ev))
	}
	body := map[string]any{"events": out}
	if len(events) > 0 && len(events) == clampViewLimit(f.Limit) {
		body["next_before_id"] = events[len(events)-1].ID
	}
	writeJSON(w, http.StatusOK, body)
}

// handlePlatformAuditExport 流式导出平台/团队/账户审计（平台管理员 + step-up）。
// 导出本身写审计（非关键，直接追链）。
func (a *authState) handlePlatformAuditExport(w http.ResponseWriter, r *http.Request) {
	params, ok := parseAuditExportParams(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.AuditRangeFilter{From: params.from, To: params.to}
	if raw := strings.TrimSpace(q.Get("scope")); raw != "" {
		switch raw {
		case "team", "account", "platform":
			f.Scope = raw
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid scope"})
			return
		}
	}
	if raw := q.Get("team_id"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team_id"})
			return
		}
		f.TeamID = n
	}
	a.auditNonCritical(r, 0, "platform.audit.export", "audit-export", map[string]any{
		"format": params.format, "scope": f.Scope, "team_id": f.TeamID,
		"from": formatOptionalTime(params.from), "to": formatOptionalTime(params.to),
	})
	streamAuditExport(w, r, a.log, a.store, f, params, "teleporter-audit-platform")
}

// —— 平台管理员 ——

type platformAdminView struct {
	UserID    uint64    `json:"user_id"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
	GrantedBy uint64    `json:"granted_by"`
}

func (a *authState) handlePlatformAdminList(w http.ResponseWriter, r *http.Request) {
	admins, err := a.store.ListPlatformAdmins(r.Context())
	if err != nil {
		storeErr(w, a.log, "platform list admins", err)
		return
	}
	out := make([]platformAdminView, 0, len(admins))
	for _, ad := range admins {
		v := platformAdminView{UserID: ad.UserID, CreatedAt: ad.CreatedAt, GrantedBy: ad.GrantedBy}
		if u, err := a.store.GetUserByID(r.Context(), ad.UserID); err == nil {
			v.Username = u.Username
			v.Email = u.Email
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"admins": out})
}

func (a *authState) handlePlatformAdminGrant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID   uint64 `json:"user_id"`
		Username string `json:"username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	var u store.User
	var err error
	if req.UserID != 0 {
		u, err = a.store.GetUserByID(r.Context(), req.UserID)
	} else if strings.TrimSpace(req.Username) != "" {
		u, err = a.store.GetUserByUsernameOrEmail(r.Context(), strings.TrimSpace(req.Username))
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id or username required"})
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform resolve user", err)
		return
	}
	si, _ := sessionFrom(r)
	if err := a.store.AddPlatformAdmin(r.Context(), u.ID, si.User.ID); err != nil {
		switch {
		case errors.Is(err, store.ErrExists):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "already_platform_admin"})
		case errors.Is(err, store.ErrUserDisabled):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_disabled"})
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		default:
			storeErr(w, a.log, "platform grant admin", err)
		}
		return
	}
	a.auditPlatform(r, "platform.admin.grant", auditTargetUser(u.ID), map[string]any{
		"user_id": u.ID, "username": u.Username,
	})
	writeJSON(w, http.StatusOK, map[string]any{"admin": platformAdminView{
		UserID: u.ID, Username: u.Username, Email: u.Email,
		CreatedAt: time.Now().UTC(), GrantedBy: si.User.ID,
	}})
}

func (a *authState) handlePlatformAdminRevoke(w http.ResponseWriter, r *http.Request) {
	uid, err := strconv.ParseUint(r.PathValue("user_id"), 10, 64)
	if err != nil || uid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user_id"})
		return
	}
	u, err := a.store.GetUserByID(r.Context(), uid)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err != nil {
		storeErr(w, a.log, "platform get user", err)
		return
	}
	if err := a.store.RemovePlatformAdmin(r.Context(), uid); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "platform admin not found"})
		case errors.Is(err, store.ErrLastPlatformAdmin):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "last_platform_admin",
				"message": "不允许撤销最后一个平台管理员",
			})
		default:
			storeErr(w, a.log, "platform revoke admin", err)
		}
		return
	}
	a.auditPlatform(r, "platform.admin.revoke", auditTargetUser(uid), map[string]any{
		"user_id": uid, "username": u.Username,
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": uid})
}
