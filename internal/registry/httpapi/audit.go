package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/njarr/overlink/internal/registry/store"
)

// registerAuditRoutes 注册团队审计查询（owner/admin，仅 Cookie；Bearer 在
// 认证中间件阶段已被拒绝）。
func registerAuditRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	s := a.store
	mux.HandleFunc("GET /v1/teams/{id}/audit", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleAdmin)
		if !ok {
			return
		}
		limit := 0
		if raw := r.URL.Query().Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid limit"})
				return
			}
			limit = n
		}
		var beforeID uint64
		if raw := r.URL.Query().Get("before_id"); raw != "" {
			n, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid before_id"})
				return
			}
			beforeID = n
		}
		events, err := s.ListTeamAudit(r.Context(), team.ID, limit, beforeID)
		if err != nil {
			storeErr(w, log, "list team audit", err)
			return
		}
		if events == nil {
			events = []store.AuditEvent{}
		}
		out := make([]auditEventView, 0, len(events))
		for _, ev := range events {
			out = append(out, viewAuditEvent(ev))
		}
		body := map[string]any{"events": out}
		// 满页时提示下一页游标（前端以最后一条 id 作为 before_id）。
		if len(events) > 0 && len(events) == clampViewLimit(limit) {
			body["next_before_id"] = events[len(events)-1].ID
		}
		writeJSON(w, http.StatusOK, body)
	})
}

// clampViewLimit 与 store 的分页上限保持一致，仅用于判断是否还有下一页。
func clampViewLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	if limit > 500 {
		return 500
	}
	return limit
}

type auditEventView struct {
	ID          uint64         `json:"id"`
	At          time.Time      `json:"at"`
	Scope       string         `json:"scope"`
	TeamID      uint64         `json:"team_id,omitempty"`
	Actor       string         `json:"actor"`
	ActorUserID uint64         `json:"actor_user_id,omitempty"`
	Roles       []string       `json:"roles"`
	Method      string         `json:"method"`
	Action      string         `json:"action"`
	Target      string         `json:"target"`
	Detail      map[string]any `json:"detail,omitempty"`
	IP          string         `json:"ip,omitempty"`
}

// viewAuditEvent 统一团队/平台审计响应形状（scope 由存储回填）。
func viewAuditEvent(ev store.AuditEvent) auditEventView {
	roles := ev.Roles
	if roles == nil {
		roles = []string{}
	}
	scope := ev.Scope
	if scope == "" {
		scope = store.DeriveAuditScope(ev.TeamID)
	}
	return auditEventView{
		ID: ev.ID, At: ev.At, Scope: scope, TeamID: ev.TeamID,
		Actor: ev.Actor, ActorUserID: ev.ActorUserID, Roles: roles,
		Method: ev.Method, Action: ev.Action, Target: ev.Target, Detail: ev.Detail, IP: ev.IP,
	}
}

// audit 追加一条团队维度审计（操作者取当前会话；失败仅记日志，不阻断业务）。
func (a *authState) audit(r *http.Request, teamID uint64, action, target string, detail map[string]any) {
	ev := store.AuditEvent{
		TeamID: teamID,
		Method: r.Method,
		Action: action,
		Target: target,
		Detail: detail,
		IP:     clientIP(r),
	}
	if si, ok := sessionFrom(r); ok {
		ev.ActorUserID = si.User.ID
		ev.Actor = si.User.Username
		ev.Roles = []string{string(si.Session.Role)}
	} else {
		ev.Actor = "system"
	}
	a.appendAudit(r.Context(), ev)
}

// auditAccount 追加一条账户级审计（TeamID=0；登录/注册/验证/改密/TOTP 等）。
func (a *authState) auditAccount(ctx context.Context, r *http.Request, userID uint64, username, action, target string, detail map[string]any) {
	a.appendAudit(ctx, store.AuditEvent{
		ActorUserID: userID,
		Actor:       username,
		Method:      r.Method,
		Action:      action,
		Target:      target,
		Detail:      detail,
		IP:          clientIP(r),
	})
}

// auditWithRoles 追加一条显式角色快照的团队审计（接受邀请后会话已切换团队，
// 需记录新团队角色而非请求开始时的旧角色）。
func (a *authState) auditWithRoles(ctx context.Context, r *http.Request, teamID, userID uint64, username string,
	role store.TeamRole, action, target string, detail map[string]any) {
	a.appendAudit(ctx, store.AuditEvent{
		TeamID:      teamID,
		ActorUserID: userID,
		Actor:       username,
		Roles:       []string{string(role)},
		Method:      r.Method,
		Action:      action,
		Target:      target,
		Detail:      detail,
		IP:          clientIP(r),
	})
}

// appendAudit 以短超时追加审计；失败只记录错误（append-only、不阻断业务）。
// 使用 WithoutCancel：客户端断开不应丢掉已发生的业务审计。
func (a *authState) appendAudit(ctx context.Context, ev store.AuditEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	if ev.Roles == nil {
		ev.Roles = []string{}
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := a.store.AppendAudit(cctx, ev); err != nil {
		a.log.Warn("append audit", "action", ev.Action, "err", err)
	}
}

// auditPlatform 追加一条平台作用域审计（TeamID=0、scope=platform；不记录
// 任何 secret/TOTP/恢复码）。失败仅记日志，不阻断业务。
func (a *authState) auditPlatform(r *http.Request, action, target string, detail map[string]any) {
	ev := store.AuditEvent{
		Scope:  "platform",
		Method: r.Method,
		Action: action,
		Target: target,
		Detail: detail,
		IP:     clientIP(r),
	}
	if si, ok := sessionFrom(r); ok {
		ev.ActorUserID = si.User.ID
		ev.Actor = si.User.Username
		ev.Roles = []string{"platform_admin"}
	} else {
		ev.Actor = "system"
	}
	a.appendAudit(r.Context(), ev)
}

func auditTargetUser(id uint64) string { return fmt.Sprintf("user:%d", id) }
