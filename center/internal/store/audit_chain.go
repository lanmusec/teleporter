package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strconv"
	"time"
)

// Shared canonicalization and verification logic for the single-tenant audit
// hash chain.
//
// canonicalization v2: events are encoded in a fixed field order (time in UTC
// with microsecond precision; detail uses the stable JSON text provided by the
// storage layer). hash = sha256(prev_hash || canonical). The version number is
// part of the canonical form ("v":2). A single-tenant deployment has only one
// global chain; after migration 0017 rebuilds the audit table, audit history
// restarts at v2 (the old chain is not retained; back up the database first).

const auditHashVersion = 2

// auditCanonicalV2 is the canonical encoding of a chained event (excludes ID/hash itself to avoid self-reference after insertion).
type auditCanonicalV2 struct {
	Version     int             `json:"v"`
	Seq         int64           `json:"seq"`
	At          string          `json:"at"`
	ActorUserID uint64          `json:"actor_user_id"`
	Actor       string          `json:"actor"`
	Roles       []string        `json:"roles"`
	Method      string          `json:"method"`
	Action      string          `json:"action"`
	Target      string          `json:"target"`
	Detail      json.RawMessage `json:"detail,omitempty"`
	IP          string          `json:"ip"`
}

// auditHead is a chain-head snapshot (for verification).
type auditHead struct {
	LastHash    []byte
	LastSeq     int64
	HashVersion int
}

// normalizeAuditEvent normalizes time/roles.
func normalizeAuditEvent(ev AuditEvent) AuditEvent {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	// PostgreSQL timestamptz has microsecond precision; truncate uniformly so append and verify use the same instant.
	ev.At = ev.At.UTC().Truncate(time.Microsecond)
	if ev.Roles == nil {
		ev.Roles = []string{}
	}
	return ev
}

// auditDetailJSON returns the JSON written to the detail column (empty detail is written as {}).
func auditDetailJSON(detail map[string]any) ([]byte, error) {
	if len(detail) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(detail)
}

// canonicalAuditBytes produces the v2 canonical bytes. detailRaw must be the
// storage layer's stable representation: PostgreSQL uses the jsonb text
// (normalized by the database before append and read directly from the column
// during verification), while the in-memory implementation uses encoding/json
// output.
func canonicalAuditBytes(ev AuditEvent, detailRaw []byte) ([]byte, error) {
	detail := bytes.TrimSpace(detailRaw)
	if len(detail) == 0 || bytes.Equal(detail, []byte("null")) || bytes.Equal(detail, []byte("{}")) {
		detail = nil
	}
	payload := auditCanonicalV2{
		Version:     auditHashVersion,
		Seq:         ev.ChainSeq,
		At:          ev.At.UTC().Format(time.RFC3339Nano),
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

// auditChainHash computes sha256(prev || canonical).
func auditChainHash(prev, canonical []byte) []byte {
	h := sha256.New()
	h.Write(prev)
	h.Write(canonical)
	return h.Sum(nil)
}

// auditVerifier recomputes the global chain in order and collects break points.
type auditVerifier struct {
	expected  int64 // the next expected chain_seq
	prevHash  []byte
	lastHash  []byte
	lastSeq   int64
	lastRowID uint64
	seen      bool
	breaks    []AuditBreak
}

func newAuditVerifier() *auditVerifier {
	return &auditVerifier{expected: 1}
}

func (v *auditVerifier) addBreak(ev AuditEvent, kind, detail string) {
	v.breaks = append(v.breaks, AuditBreak{
		RowID: ev.ID, Seq: ev.ChainSeq, Kind: kind, Detail: detail,
	})
}

// add verifies one chained row (the caller must pass rows in ascending chain_seq order).
func (v *auditVerifier) add(ev AuditEvent, detailRaw []byte) {
	if ev.HashVersion != auditHashVersion {
		v.addBreak(ev, AuditBreakHashVersion,
			"unsupported hash_version "+strconv.Itoa(ev.HashVersion))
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
	// Continue chaining with the stored hash: a single-row tamper should localize
	// to that row, avoiding cascading false reports.
	v.prevHash = ev.Hash
	v.expected = ev.ChainSeq + 1
	v.lastHash, v.lastSeq, v.lastRowID, v.seen = ev.Hash, ev.ChainSeq, ev.ID, true
}

// finish compares the chain head with the last chained row, detecting tail deletion/head tampering.
func (v *auditVerifier) finish(head *auditHead) []AuditBreak {
	switch {
	case head == nil && v.seen:
		v.breaks = append(v.breaks, AuditBreak{
			RowID: v.lastRowID, Seq: v.lastSeq,
			Kind: AuditBreakHead, Detail: "audit head row missing",
		})
	case head != nil && head.LastSeq != v.lastSeq:
		v.breaks = append(v.breaks, AuditBreak{
			RowID: v.lastRowID, Seq: head.LastSeq,
			Kind: AuditBreakHead, Detail: "head last_seq does not match last chained row",
		})
	case head != nil && !bytes.Equal(normalizeHash(head.LastHash), normalizeHash(v.lastHash)):
		v.breaks = append(v.breaks, AuditBreak{
			RowID: v.lastRowID, Seq: head.LastSeq,
			Kind: AuditBreakHead, Detail: "head last_hash does not match last chained row",
		})
	}
	return v.breaks
}

// normalizeHash treats nil and empty bytes as the same "first row has no predecessor" value.
func normalizeHash(h []byte) []byte {
	if len(h) == 0 {
		return nil
	}
	return h
}

// auditRowsDetailRaw produces canonical text consistent with the stored detail for the in-memory implementation.
func auditRowsDetailRaw(ev AuditEvent) ([]byte, error) {
	return auditDetailJSON(ev.Detail)
}

// decodeAuditEventJSON decodes an outbox payload, keeping numbers as
// json.Number to avoid precision loss for large integers through float64
// round-trips (canonicalization is redone by the storage layer).
func decodeAuditEventJSON(raw []byte, ev *AuditEvent) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(ev)
}

// cloneAuditDetail deep-copies the detail (JSON round-trip, keeping numbers as
// json.Number) so callers cannot mutate the map after Append and break
// append-only semantics.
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
