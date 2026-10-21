package httpapi

import (
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// T4-D 导出上限：单次导出最多 100000 行、每批 500 行（流式，内存有界）。
// auditExportMaxRows 为变量以便测试覆盖上限边界（生产不修改）。
const auditExportBatch = 500

var auditExportMaxRows = 100000

// registerAuditRoutes 注册团队审计查询/导出（owner/admin，仅 Cookie；Bearer 在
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

	// GET /v1/teams/{id}/audit/export?format=jsonl|csv&from&to
	// 流式输出链字段；导出本身记审计（非关键，best-effort 直接追链）。
	mux.HandleFunc("GET /v1/teams/{id}/audit/export", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleAdmin)
		if !ok {
			return
		}
		params, ok := parseAuditExportParams(w, r)
		if !ok {
			return
		}
		a.auditNonCritical(r, team.ID, "audit.export", fmt.Sprintf("team:%d", team.ID), map[string]any{
			"format": params.format, "from": formatOptionalTime(params.from), "to": formatOptionalTime(params.to),
		})
		streamAuditExport(w, r, log, a.store, store.AuditRangeFilter{
			Scope: "team", TeamID: team.ID, From: params.from, To: params.to,
		}, params, fmt.Sprintf("teleporter-audit-team-%d", team.ID))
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
	ChainSeq    int64          `json:"chain_seq,omitempty"`
	HashVersion int            `json:"hash_version"`
	PrevHash    []byte         `json:"prev_hash,omitempty"`
	Hash        []byte         `json:"hash,omitempty"`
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
		ChainSeq: ev.ChainSeq, HashVersion: ev.HashVersion,
		PrevHash: ev.PrevHash, Hash: ev.Hash,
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

// criticalAuditActions 的关键动作前缀/精确集合（outbox 必达）：平台/peering/
// 团队/邀请/token/密码/ACL 全量，以及成员角色、用户创建/禁用/启用、节点吊销、
// 网络创建/删除/配置、TOTP 启用/禁用/重置等生命周期操作。
// 登录/注册/邮箱验证/读取/导出等保持 best-effort 直接追链（不承诺完整性）。
var criticalAuditPrefixes = []string{
	"platform.", "peering.",
	"team.", "invite.", "token.", "api_token.", "password.",
	"acl.",
	"network.create", "network.delete", "network.config",
	"user.create", "user.disable", "user.enable",
	"member.role", "node.revoke",
	"totp.enable", "totp.disable", "totp.reset",
}

func criticalAuditAction(action string) bool {
	for _, prefix := range criticalAuditPrefixes {
		if strings.HasPrefix(action, prefix) {
			return true
		}
	}
	switch action {
	case "member.remove", "member.leave",
		"enroll_token.create", "enroll_token.delete",
		"user.reset_password", "user.totp_reset",
		"admin.reset_password", "admin.reset_totp", "admin.ensure_owner":
		return true
	}
	return false
}

// appendAudit 追加审计：关键操作先写 outbox（持久重试），随后尽力立即分发以便
// UI/测试即时可见；分发失败时事件保留 pending，由后台分发器重试。非关键操作
// best-effort 直接追链。使用 WithoutCancel：客户端断开不应丢掉已发生的业务审计。
//
// 注意 outbox 写入发生在业务 mutation 提交之后，不在同一数据库事务内；两者之间
// 进程崩溃仍可能丢失该条审计（残余窗口，见 docs/t4-platform-peering-ha-design.md
// §6.1）。若 outbox 写入本身失败（瞬时数据库/连接错误），这里立即回退一次直接
// 追链，避免静默丢审计；回退也失败时记录 error（业务已完成，无法回滚）。
func (a *authState) appendAudit(ctx context.Context, ev store.AuditEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	if ev.Roles == nil {
		ev.Roles = []string{}
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if !criticalAuditAction(ev.Action) {
		a.appendAuditDirect(cctx, ev)
		return
	}
	if err := a.store.AppendAuditOutbox(cctx, ev); err != nil {
		a.log.Error("append audit outbox; falling back to direct chain",
			"action", ev.Action, "err", err)
		if ferr := a.store.AppendAudit(cctx, ev); ferr != nil {
			a.log.Error("append audit fallback failed; audit event lost",
				"action", ev.Action, "outbox_err", err, "err", ferr)
		}
		return
	}
	// 尽力即时链化（减少 UI 延迟）；失败保持 pending，由 registry.Run 的
	// 5s 分发器重试。多实例并发由 store 的 SKIP LOCKED/链头锁保证安全。
	if _, err := a.store.ProcessAuditOutbox(cctx, 100); err != nil {
		a.log.Warn("process audit outbox", "action", ev.Action, "err", err)
	}
}

// appendAuditDirect 直接追链（非关键事件/导出自身审计/恢复 CLI 语义）。
func (a *authState) appendAuditDirect(ctx context.Context, ev store.AuditEvent) {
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

// auditNonCritical 直接追链（即使 action 前缀属于关键集合，例如 platform 导出）。
func (a *authState) auditNonCritical(r *http.Request, teamID uint64, action, target string, detail map[string]any) {
	ev := store.AuditEvent{
		TeamID: teamID,
		Method: r.Method,
		Action: action,
		Target: target,
		Detail: detail,
		IP:     clientIP(r),
	}
	if teamID == 0 && strings.HasPrefix(action, "platform.") {
		ev.Scope = "platform"
	}
	if si, ok := sessionFrom(r); ok {
		ev.ActorUserID = si.User.ID
		ev.Actor = si.User.Username
		ev.Roles = []string{string(si.Session.Role)}
	} else {
		ev.Actor = "system"
	}
	if ev.Scope == "platform" {
		ev.Roles = []string{"platform_admin"}
	}
	a.appendAuditDirect(r.Context(), ev)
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

// —— T4-D 导出 ——

type auditExportParams struct {
	format string
	from   time.Time
	to     time.Time
}

// parseAuditExportParams 解析 format/from/to（RFC3339 或 YYYY-MM-DD）。
func parseAuditExportParams(w http.ResponseWriter, r *http.Request) (auditExportParams, bool) {
	q := r.URL.Query()
	p := auditExportParams{format: strings.ToLower(strings.TrimSpace(q.Get("format")))}
	if p.format == "" {
		p.format = "jsonl"
	}
	if p.format != "jsonl" && p.format != "csv" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid format (jsonl|csv)"})
		return auditExportParams{}, false
	}
	var err error
	if p.from, err = parseAuditTime(q.Get("from")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid from (RFC3339 or YYYY-MM-DD)"})
		return auditExportParams{}, false
	}
	if p.to, err = parseAuditTime(q.Get("to")); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid to (RFC3339 or YYYY-MM-DD)"})
		return auditExportParams{}, false
	}
	// 仅日期作为 to 时包含当天：按 24h 补齐。
	if raw := strings.TrimSpace(q.Get("to")); len(raw) == 10 && !p.to.IsZero() {
		p.to = p.to.Add(24*time.Hour - time.Nanosecond)
	}
	if !p.from.IsZero() && !p.to.IsZero() && p.from.After(p.to) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from must be before to"})
		return auditExportParams{}, false
	}
	return p, true
}

func parseAuditTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02", raw)
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// streamAuditExport 按 id 升序分批流式输出（每批 500，最多 auditExportMaxRows
// 行）。先以 count(limit+1) 探测是否超限，超限时在写响应体前设置
// X-Audit-Truncated: true（前端可直接读取响应头）；流式循环每批多取 1 行，
// 确保恰好 maxRows 行不会被误判截断；结束时仍通过 HTTP Trailer
// X-Teleporter-Export-Truncated: true 标记。
func streamAuditExport(w http.ResponseWriter, r *http.Request, log *slog.Logger, s store.Store,
	f store.AuditRangeFilter, p auditExportParams, filenamePrefix string) {
	maxRows := auditExportMaxRows
	// 预探测（最多扫描 maxRows+1 行）：只有真正存在额外行才提前声明截断，
	// 恰好 maxRows 行必须完整导出且不标记截断。
	if n, err := s.CountAuditRange(r.Context(), f, maxRows); err != nil {
		log.Warn("audit export count", "err", err)
	} else if n > maxRows {
		w.Header().Set("X-Audit-Truncated", "true")
	}
	switch p.format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	}
	ext := p.format
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.%s"`,
		filenamePrefix, time.Now().UTC().Format("20060102T150405Z"), ext))
	w.Header().Set("Trailer", "X-Teleporter-Export-Truncated")
	w.WriteHeader(http.StatusOK)

	var (
		cw        *csv.Writer
		enc       *json.Encoder
		emitted   int
		lastID    uint64
		truncated bool
	)
	if p.format == "csv" {
		cw = csv.NewWriter(w)
		_ = cw.Write([]string{
			"id", "at", "scope", "scope_id", "team_id", "actor_user_id", "actor", "roles",
			"method", "action", "target", "detail", "ip",
			"chain_seq", "hash_version", "prev_hash", "hash",
		})
	} else {
		enc = json.NewEncoder(w)
	}

	for emitted < maxRows {
		// 每批多取 1 行作为前瞻：len>take 表示后面还有行。剩余额度不足一批时
		// take 收缩，避免多写超过上限。
		take := auditExportBatch
		if rem := maxRows - emitted; rem < take {
			take = rem
		}
		f.Limit = take + 1
		f.AfterID = lastID
		events, err := s.ListAuditRange(r.Context(), f)
		if err != nil {
			log.Warn("audit export query", "err", err)
			return
		}
		hasMore := len(events) > take
		if hasMore {
			events = events[:take]
		}
		for _, ev := range events {
			var writeErr error
			if p.format == "csv" {
				writeErr = writeAuditCSVRow(cw, ev)
			} else {
				writeErr = enc.Encode(ev)
			}
			if writeErr != nil {
				log.Warn("audit export write", "err", writeErr)
				return
			}
			lastID = ev.ID
			emitted++
		}
		if cw != nil {
			cw.Flush()
			if err := cw.Error(); err != nil {
				log.Warn("audit export flush", "err", err)
				return
			}
		}
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		if !hasMore {
			break
		}
		if emitted >= maxRows {
			truncated = true
			break
		}
	}
	if truncated {
		// Trailer 需在首次 Flush 前声明（已在上面设置），处理端可检测截断。
		w.Header().Set("X-Teleporter-Export-Truncated", "true")
		log.Warn("audit export truncated", "rows", emitted)
	}
}

// auditCSVNeutralize 防 CSV 公式注入：以 = + - @、制表符或回车开头的字符串
// 单元格前置单引号（OWASP CSV injection 缓解）。仅处理文本字段，数字列由
// 本服务格式化，不受影响。
func auditCSVNeutralize(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// writeAuditCSVRow 输出一行 CSV（hash 以 hex 表示，detail/roles 为 JSON）。
// 所有字符串单元格经 auditCSVNeutralize 处理，避免 actor/target/detail 等
// 被电子表格解释为公式。
func writeAuditCSVRow(cw *csv.Writer, ev store.AuditEvent) error {
	roles, err := json.Marshal(ev.Roles)
	if err != nil {
		return err
	}
	detail := []byte("{}")
	if len(ev.Detail) > 0 {
		if detail, err = json.Marshal(ev.Detail); err != nil {
			return err
		}
	}
	scopeID := uint64(0)
	if ev.Scope == "team" {
		scopeID = ev.TeamID
	}
	return cw.Write([]string{
		strconv.FormatUint(ev.ID, 10),
		auditCSVNeutralize(ev.At.UTC().Format(time.RFC3339Nano)),
		auditCSVNeutralize(ev.Scope),
		strconv.FormatUint(scopeID, 10),
		strconv.FormatUint(ev.TeamID, 10),
		strconv.FormatUint(ev.ActorUserID, 10),
		auditCSVNeutralize(ev.Actor),
		auditCSVNeutralize(string(roles)),
		auditCSVNeutralize(ev.Method),
		auditCSVNeutralize(ev.Action),
		auditCSVNeutralize(ev.Target),
		auditCSVNeutralize(string(detail)),
		auditCSVNeutralize(ev.IP),
		strconv.FormatInt(ev.ChainSeq, 10),
		strconv.Itoa(ev.HashVersion),
		auditCSVNeutralize(hex.EncodeToString(ev.PrevHash)),
		auditCSVNeutralize(hex.EncodeToString(ev.Hash)),
	})
}

func auditTargetUser(id uint64) string { return fmt.Sprintf("user:%d", id) }
