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

// T4-D export limits: at most 100000 rows per export, 500 rows per batch
// (streaming, bounded memory). auditExportMaxRows is a variable so tests can
// exercise the limit boundary (never modified in production).
const auditExportBatch = 500

var auditExportMaxRows = 100000

// registerAuditRoutes registers global audit query/export (system administrators only).
func registerAuditRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	s := a.store
	mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		q := r.URL.Query()
		limit := 0
		if raw := q.Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_limit"})
				return
			}
			limit = n
		}
		var beforeID uint64
		if raw := q.Get("before_id"); raw != "" {
			n, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_before_id"})
				return
			}
			beforeID = n
		}
		events, err := s.ListAudit(r.Context(), store.AuditFilter{
			Actor:    strings.TrimSpace(q.Get("actor")),
			Action:   strings.TrimSpace(q.Get("action")),
			Limit:    limit,
			BeforeID: beforeID,
		})
		if err != nil {
			storeErr(w, log, "list audit", err)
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
		// On a full page, hint the next-page cursor (the frontend uses the last id as before_id).
		if len(events) > 0 && len(events) == clampViewLimit(limit) {
			body["next_before_id"] = events[len(events)-1].ID
		}
		writeJSON(w, http.StatusOK, body)
	})

	// GET /v1/audit/export?format=jsonl|csv&from&to
	// Streams the global chain fields; the export itself is audited (non-critical, best-effort direct chaining).
	mux.HandleFunc("GET /v1/audit/export", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		params, ok := parseAuditExportParams(w, r)
		if !ok {
			return
		}
		a.auditNonCritical(r, "audit.export", "audit:global", map[string]any{
			"format": params.format, "from": formatOptionalTime(params.from), "to": formatOptionalTime(params.to),
		})
		streamAuditExport(w, r, log, a.store, store.AuditRangeFilter{
			From: params.from, To: params.to,
		}, params, "teleporter-audit")
	})
}

// clampViewLimit matches the store's pagination caps and is only used to tell whether another page exists.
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

// viewAuditEvent unifies the global audit response shape.
func viewAuditEvent(ev store.AuditEvent) auditEventView {
	roles := ev.Roles
	if roles == nil {
		roles = []string{}
	}
	return auditEventView{
		ID: ev.ID, At: ev.At,
		Actor: ev.Actor, ActorUserID: ev.ActorUserID, Roles: roles,
		Method: ev.Method, Action: ev.Action, Target: ev.Target, Detail: ev.Detail, IP: ev.IP,
		ChainSeq: ev.ChainSeq, HashVersion: ev.HashVersion,
		PrevHash: ev.PrevHash, Hash: ev.Hash,
	}
}

// audit appends one global audit record (actor from the current session; failures only log and do not block business).
func (a *authState) audit(r *http.Request, action, target string, detail map[string]any) {
	ev := store.AuditEvent{
		Method: r.Method,
		Action: action,
		Target: target,
		Detail: detail,
		IP:     clientIP(r),
	}
	if si, ok := sessionFrom(r); ok {
		ev.ActorUserID = si.User.ID
		ev.Actor = si.User.Username
		ev.Roles = []string{si.User.Role}
	} else {
		ev.Actor = "system"
	}
	a.appendAudit(r.Context(), ev)
}

// auditAccount appends an account-level audit record (login/password change and other operations outside business routes).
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

// criticalAuditActions is the prefix/exact set of critical actions (outbox,
// guaranteed delivery): lifecycle writes such as users/networks/members/gateway
// invites/passwords. Logins/reads/exports stay best-effort direct chaining
// (without completeness guarantees).
var criticalAuditPrefixes = []string{
	"gateway_invite.",
	"password.",
	"network.create", "network.delete", "network.config",
}

func criticalAuditAction(action string) bool {
	for _, prefix := range criticalAuditPrefixes {
		if strings.HasPrefix(action, prefix) {
			return true
		}
	}
	switch action {
	case "member.add", "member.remove",
		"user.create", "user.disable", "user.enable", "user.role", "user.reset_password",
		"admin.reset_password", "admin.ensure_admin",
		"node.revoke", "relay.config":
		return true
	}
	return false
}

// appendAudit appends audit: critical operations first write the outbox
// (persistent retries), then try immediate dispatch so the UI/tests see them
// right away; if dispatch fails the event stays pending for the background
// distributor to retry. Non-critical operations use best-effort direct chaining.
// Uses WithoutCancel: a client disconnect must not drop audit records for
// operations that already happened.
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
	if _, err := a.store.ProcessAuditOutbox(cctx, 100); err != nil {
		a.log.Warn("process audit outbox", "action", ev.Action, "err", err)
	}
}

// appendAuditDirect chains directly (non-critical events/auditing of exports themselves).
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

// auditNonCritical chains directly (e.g. auditing an export itself).
func (a *authState) auditNonCritical(r *http.Request, action, target string, detail map[string]any) {
	ev := store.AuditEvent{
		Method: r.Method,
		Action: action,
		Target: target,
		Detail: detail,
		IP:     clientIP(r),
	}
	if si, ok := sessionFrom(r); ok {
		ev.ActorUserID = si.User.ID
		ev.Actor = si.User.Username
		ev.Roles = []string{si.User.Role}
	} else {
		ev.Actor = "system"
	}
	a.appendAuditDirect(r.Context(), ev)
}

// —— T4-D export ——

type auditExportParams struct {
	format string
	from   time.Time
	to     time.Time
}

// parseAuditExportParams parses format/from/to (RFC3339 or YYYY-MM-DD).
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
	// A date-only to includes the whole day: extend by 24h.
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

// streamAuditExport streams output in ascending id order in batches (500 per
// batch, at most auditExportMaxRows rows). It first probes with count(limit+1)
// for overflow and, if over, sets X-Audit-Truncated: true before writing the
// response body (the frontend can read the header directly). The streaming loop
// reads one extra row per batch so exactly maxRows rows are not misjudged as
// truncated; at the end it still marks truncation via the HTTP Trailer
// X-Teleporter-Export-Truncated: true.
func streamAuditExport(w http.ResponseWriter, r *http.Request, log *slog.Logger, s store.Store,
	f store.AuditRangeFilter, p auditExportParams, filenamePrefix string) {
	maxRows := auditExportMaxRows
	// Pre-probe (scans at most maxRows+1 rows): only declare truncation upfront
	// when extra rows really exist; exactly maxRows rows must export fully and
	// must not be marked truncated.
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
			"id", "at", "actor_user_id", "actor", "roles",
			"method", "action", "target", "detail", "ip",
			"chain_seq", "hash_version", "prev_hash", "hash",
		})
	} else {
		enc = json.NewEncoder(w)
	}

	for emitted < maxRows {
		// Read one extra row per batch as lookahead: len>take means more rows
		// follow. When the remaining quota is less than a batch, take shrinks to
		// avoid writing past the cap.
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
		// The Trailer must be declared before the first Flush (already set above); the handler side can detect truncation.
		w.Header().Set("X-Teleporter-Export-Truncated", "true")
		log.Warn("audit export truncated", "rows", emitted)
	}
}

// auditCSVNeutralize prevents CSV formula injection: string cells starting with
// = + - @, tab, or carriage return are prefixed with a single quote (OWASP CSV
// injection mitigation). Only text fields are handled; numeric columns are
// formatted by this service and are unaffected.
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

// writeAuditCSVRow writes one CSV row (hash as hex, detail/roles as JSON). All
// string cells pass through auditCSVNeutralize so actor/target/detail etc. are
// not interpreted as formulas by spreadsheet software.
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
	return cw.Write([]string{
		strconv.FormatUint(ev.ID, 10),
		auditCSVNeutralize(ev.At.UTC().Format(time.RFC3339Nano)),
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
