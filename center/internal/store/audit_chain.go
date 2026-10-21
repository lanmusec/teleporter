package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// T4-D 审计哈希链的共享规范化与校验逻辑。
//
// canonicalization v1：按固定字段顺序编码事件（时间 UTC、微秒精度；detail
// 使用存储层给出的稳定 JSON 文本）。hash = sha256(prev_hash || canonical)。
// 版本号参与 canonical（"v":1），未来字段/编码变更通过 hash_version 演进，
// 旧链仍按旧版本重算。

const auditHashVersionV1 = 1

// auditCanonicalV1 是链化事件的规范编码（不含 ID/hash 自身，避免插入后自引用）。
type auditCanonicalV1 struct {
	Version     int             `json:"v"`
	Seq         int64           `json:"seq"`
	At          string          `json:"at"`
	Scope       string          `json:"scope"`
	ScopeID     uint64          `json:"scope_id"`
	TeamID      uint64          `json:"team_id"`
	ActorUserID uint64          `json:"actor_user_id"`
	Actor       string          `json:"actor"`
	Roles       []string        `json:"roles"`
	Method      string          `json:"method"`
	Action      string          `json:"action"`
	Target      string          `json:"target"`
	Detail      json.RawMessage `json:"detail,omitempty"`
	IP          string          `json:"ip"`
}

// auditHead 是链头快照（校验用）。
type auditHead struct {
	LastHash    []byte
	LastSeq     int64
	HashVersion int
}

// normalizeAuditEvent 归一化 scope/时间/角色，并返回分链 scope_id。
// scope 为空时按 TeamID 推导；team 必须携带非零 TeamID，account/platform
// 的 scope_id 恒为 0（TeamID 必须为 0，避免同一链被两种过滤条件拆开）。
func normalizeAuditEvent(ev AuditEvent) (AuditEvent, uint64, error) {
	if ev.Scope == "" {
		ev.Scope = DeriveAuditScope(ev.TeamID)
	}
	var scopeID uint64
	switch ev.Scope {
	case "team":
		if ev.TeamID == 0 {
			return AuditEvent{}, 0, ErrInvalidArgument
		}
		scopeID = ev.TeamID
	case "account", "platform":
		if ev.TeamID != 0 {
			return AuditEvent{}, 0, ErrInvalidArgument
		}
	default:
		return AuditEvent{}, 0, ErrInvalidArgument
	}
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	// PostgreSQL timestamptz 精度为微秒；统一截断，保证追加与校验使用同一时刻。
	ev.At = ev.At.UTC().Truncate(time.Microsecond)
	if ev.Roles == nil {
		ev.Roles = []string{}
	}
	return ev, scopeID, nil
}

// auditDetailJSON 返回写入明细列的 JSON（空明细写 {}）。
func auditDetailJSON(detail map[string]any) ([]byte, error) {
	if len(detail) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(detail)
}

// canonicalAuditBytes 按 v1 生成规范字节。detailRaw 必须是存储层稳定表示：
// PostgreSQL 使用 jsonb 文本（追加前由数据库规范化，校验时直接读取列文本），
// 内存实现使用 encoding/json 输出。
func canonicalAuditBytes(ev AuditEvent, detailRaw []byte) ([]byte, error) {
	detail := bytes.TrimSpace(detailRaw)
	if len(detail) == 0 || bytes.Equal(detail, []byte("null")) || bytes.Equal(detail, []byte("{}")) {
		detail = nil
	}
	payload := auditCanonicalV1{
		Version:     auditHashVersionV1,
		Seq:         ev.ChainSeq,
		At:          ev.At.UTC().Format(time.RFC3339Nano),
		Scope:       ev.Scope,
		ScopeID:     auditScopeID(ev.Scope, ev.TeamID),
		TeamID:      ev.TeamID,
		ActorUserID: ev.ActorUserID,
		Actor:       ev.Actor,
		Roles:       ev.Roles,
		Method:      ev.Method,
		Action:      ev.Action,
		Target:      ev.Target,
		Detail:      detail,
		IP:          ev.IP,
	}
	if payload.Roles == nil {
		payload.Roles = []string{}
	}
	return json.Marshal(&payload)
}

// auditScopeID 返回分链 id：team=TeamID，account/platform=0。
func auditScopeID(scope string, teamID uint64) uint64 {
	if scope == "team" {
		return teamID
	}
	return 0
}

// auditHeadKey 是内存实现的分链键。
func auditHeadKey(scope string, scopeID uint64) string {
	return scope + "\x00" + strconv.FormatUint(scopeID, 10)
}

// parseAuditHeadKey 解析内存分链键（scope\x00scopeID）。
func parseAuditHeadKey(key string) (string, uint64) {
	idx := strings.IndexByte(key, 0)
	if idx < 0 {
		return key, 0
	}
	id, _ := strconv.ParseUint(key[idx+1:], 10, 64)
	return key[:idx], id
}

// auditChainHash 计算 sha256(prev || canonical)。
func auditChainHash(prev, canonical []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	h.Write(canonical)
	return h.Sum(nil)
}

// auditVerifier 顺序重算一条链并收集断点。
type auditVerifier struct {
	scope     string
	scopeID   uint64
	expected  int64 // 下一条期望的 chain_seq
	prevHash  []byte
	lastHash  []byte
	lastSeq   int64
	lastRowID uint64
	seen      bool
	breaks    []AuditBreak
}

func newAuditVerifier(scope string, scopeID uint64) *auditVerifier {
	return &auditVerifier{scope: scope, scopeID: scopeID, expected: 1}
}

func (v *auditVerifier) addBreak(ev AuditEvent, kind, detail string) {
	v.breaks = append(v.breaks, AuditBreak{
		Scope: v.scope, ScopeID: v.scopeID,
		RowID: ev.ID, Seq: ev.ChainSeq, Kind: kind, Detail: detail,
	})
}

// add 校验一条链化行（调用方须按 chain_seq 升序传入且已过滤 legacy）。
func (v *auditVerifier) add(ev AuditEvent, detailRaw []byte) {
	if ev.HashVersion != auditHashVersionV1 {
		v.addBreak(ev, AuditBreakHashVersion,
			"unsupported hash_version")
		v.prevHash = ev.Hash
		v.expected = ev.ChainSeq + 1
		v.lastHash, v.lastSeq, v.lastRowID, v.seen = ev.Hash, ev.ChainSeq, ev.ID, true
		return
	}
	if ev.ChainSeq != v.expected {
		v.addBreak(ev, AuditBreakMissingSeq,
			"expected chain_seq "+strconv.FormatInt(v.expected, 10))
	}
	if !bytes.Equal(normalizeHash(ev.PrevHash), normalizeHash(v.prevHash)) {
		v.addBreak(ev, AuditBreakPrevHash, "prev_hash does not match previous row")
	}
	canonical, err := canonicalAuditBytes(ev, detailRaw)
	if err != nil {
		v.addBreak(ev, AuditBreakHash, "canonicalize: "+err.Error())
	} else if !bytes.Equal(ev.Hash, auditChainHash(v.prevHash, canonical)) {
		v.addBreak(ev, AuditBreakHash, "hash does not match canonical event")
	}
	// 以存储的 hash 继续向后串联：单行篡改应只定位到该行，避免级联误报。
	v.prevHash = ev.Hash
	v.expected = ev.ChainSeq + 1
	v.lastHash, v.lastSeq, v.lastRowID, v.seen = ev.Hash, ev.ChainSeq, ev.ID, true
}

// finish 对比链头与最后一条链化行，检测链尾删除/链头篡改。
func (v *auditVerifier) finish(head *auditHead) []AuditBreak {
	switch {
	case head == nil && v.seen:
		v.breaks = append(v.breaks, AuditBreak{
			Scope: v.scope, ScopeID: v.scopeID, RowID: v.lastRowID, Seq: v.lastSeq,
			Kind: AuditBreakHead, Detail: "audit head row missing",
		})
	case head != nil && head.LastSeq != v.lastSeq:
		v.breaks = append(v.breaks, AuditBreak{
			Scope: v.scope, ScopeID: v.scopeID, RowID: v.lastRowID, Seq: head.LastSeq,
			Kind: AuditBreakHead, Detail: "head last_seq does not match last chained row",
		})
	case head != nil && !bytes.Equal(normalizeHash(head.LastHash), normalizeHash(v.lastHash)):
		v.breaks = append(v.breaks, AuditBreak{
			Scope: v.scope, ScopeID: v.scopeID, RowID: v.lastRowID, Seq: head.LastSeq,
			Kind: AuditBreakHead, Detail: "head last_hash does not match last chained row",
		})
	}
	return v.breaks
}

// normalizeHash 把 nil 与空字节视作同一"首条无前驱"值。
func normalizeHash(h []byte) []byte {
	if len(h) == 0 {
		return nil
	}
	return h
}

// auditRowsDetailRaw 为内存实现生成与存储明细一致的规范文本。
func auditRowsDetailRaw(ev AuditEvent) ([]byte, error) {
	return auditDetailJSON(ev.Detail)
}

// decodeAuditEventJSON 解码 outbox payload，数字保留为 json.Number，避免大整数
// 经 float64 往返丢失精度（canonical 由存储层重新规范化）。
func decodeAuditEventJSON(raw []byte, ev *AuditEvent) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(ev)
}

// cloneAuditDetail 深拷贝明细（JSON 往返，数字保留为 json.Number），
// 防止调用方在 Append 后修改 map 破坏 append-only 语义。
func cloneAuditDetail(detail map[string]any) (map[string]any, error) {
	if len(detail) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}
