package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

// teamInviteView 是邀请的 API 视图：created_by_username 需实时解析（创建者
// 可能已不存在，此时只回退 created_by 数字）。
type teamInviteView struct {
	ID                uint64         `json:"id"`
	Role              store.TeamRole `json:"role"`
	UsesLeft          int            `json:"uses_left"`
	ExpiresAt         time.Time      `json:"expires_at"`
	CreatedBy         uint64         `json:"created_by,omitempty"`
	CreatedByUsername string         `json:"created_by_username,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
}

// registerInviteRoutes 注册团队邀请管理（仅 Cookie：Bearer 已在中间件拒绝）。
func registerInviteRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/teams/{id}/invites", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleAdmin)
		if !ok {
			return
		}
		invites, err := s.ListTeamInvites(r.Context(), team.ID)
		if err != nil {
			storeErr(w, log, "list team invites", err)
			return
		}
		names := make(map[uint64]string)
		out := make([]teamInviteView, 0, len(invites))
		for _, inv := range invites {
			name := ""
			if inv.CreatedBy != 0 {
				if n, ok := names[inv.CreatedBy]; ok {
					name = n
				} else {
					u, err := s.GetUserByID(r.Context(), inv.CreatedBy)
					if err == nil {
						name = u.Username
					} else if !errors.Is(err, store.ErrNotFound) {
						storeErr(w, log, "resolve invite creator", err)
						return
					}
					names[inv.CreatedBy] = name
				}
			}
			out = append(out, teamInviteView{
				ID: inv.ID, Role: inv.Role, UsesLeft: inv.UsesLeft, ExpiresAt: inv.ExpiresAt,
				CreatedBy: inv.CreatedBy, CreatedByUsername: name, CreatedAt: inv.CreatedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"invites": out})
	})

	mux.HandleFunc("POST /v1/teams/{id}/invites", func(w http.ResponseWriter, r *http.Request) {
		team, actor, si, ok := a.teamAccess(w, r, store.RoleAdmin)
		if !ok {
			return
		}
		var req struct {
			Role   store.TeamRole `json:"role"`
			Uses   int            `json:"uses"`
			TTLSec int            `json:"ttl_sec"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		role := req.Role
		switch role {
		case store.RoleAdmin, store.RoleOperator, store.RoleViewer:
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_role"})
			return
		}
		// owner 可授 admin/operator/viewer；admin 仅可授 operator/viewer。
		if actor.Role == store.RoleAdmin && role == store.RoleAdmin {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_role"})
			return
		}
		uses := req.Uses
		if uses == 0 {
			uses = 1
		}
		if uses < 1 || uses > maxInviteUses {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_uses"})
			return
		}
		ttlSec := req.TTLSec
		if ttlSec == 0 {
			ttlSec = int(defaultInviteTTL / time.Second)
		}
		if ttlSec < int(minInviteTTL/time.Second) || ttlSec > int(maxInviteTTL/time.Second) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_ttl"})
			return
		}
		raw, err := newRandomHex(32)
		if err != nil {
			storeErr(w, log, "generate invite token", err)
			return
		}
		raw = "ol-inv-" + raw
		sum := sha256.Sum256([]byte(raw))
		now := time.Now().UTC()
		inv := store.TeamInvite{
			TeamID:    team.ID,
			Role:      role,
			UsesLeft:  uses,
			ExpiresAt: now.Add(time.Duration(ttlSec) * time.Second),
			CreatedBy: actor.UserID,
			CreatedAt: now,
		}
		maxPending := 0 // private 不启用上限
		if a.mode == ModeSaaS {
			maxPending = maxPendingInvitesPerTeam
		}
		id, err := s.CreateTeamInviteCapped(r.Context(), inv, sum[:], maxPending)
		switch {
		case errors.Is(err, store.ErrLimit):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "limit_exceeded",
				"message": "待用邀请已达上限（每团队最多 20 个）",
			})
			return
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
			return
		case err != nil:
			storeErr(w, log, "create team invite", err)
			return
		}
		inv.ID = id
		a.audit(r, team.ID, "invite.create", fmt.Sprintf("invite:%d", id),
			map[string]any{"role": string(role), "uses": uses, "expires_at": inv.ExpiresAt})
		log.Info("team invite created", "user", userOf(r), "team_id", team.ID, "invite_id", id, "role", role, "uses", uses)
		writeJSON(w, http.StatusOK, map[string]any{
			"invite": teamInviteView{
				ID: inv.ID, Role: inv.Role, UsesLeft: inv.UsesLeft, ExpiresAt: inv.ExpiresAt,
				CreatedBy: inv.CreatedBy, CreatedByUsername: si.User.Username, CreatedAt: inv.CreatedAt,
			},
			"token": raw,
		})
	})

	mux.HandleFunc("DELETE /v1/teams/{id}/invites/{invite_id}", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleAdmin)
		if !ok {
			return
		}
		inviteID, err := strconv.ParseUint(r.PathValue("invite_id"), 10, 64)
		if err != nil || inviteID == 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "invite not found"})
			return
		}
		if err := s.DeleteTeamInvite(r.Context(), team.ID, inviteID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "invite not found"})
				return
			}
			storeErr(w, log, "delete team invite", err)
			return
		}
		a.audit(r, team.ID, "invite.revoke", fmt.Sprintf("invite:%d", inviteID), nil)
		log.Info("team invite revoked", "user", userOf(r), "team_id", team.ID, "invite_id", inviteID)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": inviteID})
	})
}

// handleAcceptInvite 原子消费邀请（saas 事务 + 团队/用户锁校验成员/团队上限），
// 加入后切换 active_team 并轮换会话。已是成员时幂等返回当前团队视图。
func (a *authState) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	okRate, rerr := a.allowRate(r.Context(), "accept-invite:ip:"+clientIP(r), acceptInviteRateLimit, authRateWindow)
	if rerr != nil {
		a.storageUnavailable(w, rerr)
		return
	}
	if !okRate {
		writeRateLimited(w)
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token", "message": "邀请链接无效或已过期"})
		return
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(req.Token)))
	ctx := r.Context()
	inv, already, err := a.store.AcceptTeamInvite(ctx, sum[:], si.User.ID, time.Now(),
		maxMembersPerTeam, maxTeamsPerUser, a.mode == ModeSaaS)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token", "message": "邀请链接无效或已被撤销"})
		return
	case errors.Is(err, store.ErrTokenExpired):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expired", "message": "邀请链接已过期"})
		return
	case errors.Is(err, store.ErrTokenExhausted):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "exhausted", "message": "邀请使用次数已用尽"})
		return
	case errors.Is(err, store.ErrLimit):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":   "limit_exceeded",
			"message": "团队成员数或你加入的团队数已达上限",
		})
		return
	case errors.Is(err, store.ErrUserDisabled):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account_disabled", "message": "账号已被禁用"})
		return
	case err != nil:
		storeErr(w, a.log, "accept team invite", err)
		return
	}
	member, err := a.store.GetTeamMember(ctx, inv.TeamID, si.User.ID)
	if err != nil {
		storeErr(w, a.log, "load accepted membership", err)
		return
	}
	if err := a.rotateSession(ctx, w, si.Token, func(sess *session) {
		sess.ActiveTeamID = inv.TeamID
		sess.Role = member.Role
	}); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		a.storageUnavailable(w, err)
		return
	}
	a.auditWithRoles(ctx, r, inv.TeamID, si.User.ID, si.User.Username, member.Role,
		"invite.accept", auditTargetUser(si.User.ID),
		map[string]any{"invite_id": inv.ID, "already_member": already, "role": string(member.Role)})
	a.log.Info("team invite accepted", "user", si.User.Username, "team_id", inv.TeamID,
		"invite_id", inv.ID, "role", member.Role, "already_member", already)
	payload, err := a.authPayload(ctx, si.User, inv.TeamID)
	if err != nil {
		storeErr(w, a.log, "accept invite payload", err)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}
