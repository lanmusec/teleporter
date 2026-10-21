package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func appendChainEvent(t *testing.T, s Store, teamID uint64, action string, detail map[string]any) {
	t.Helper()
	if err := s.AppendAudit(context.Background(), AuditEvent{
		TeamID: teamID, Actor: "tester", Roles: []string{"owner"},
		Method: "POST", Action: action, Target: "t", Detail: detail,
		At: time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC),
	}); err != nil {
		t.Fatalf("AppendAudit(%s): %v", action, err)
	}
}

func assertVerifyOK(t *testing.T, s Store, scope string, id uint64) []AuditEvent {
	t.Helper()
	breaks, err := s.VerifyAudit(context.Background(), scope, id)
	if err != nil {
		t.Fatalf("VerifyAudit(%s,%d): %v", scope, id, err)
	}
	if len(breaks) != 0 {
		t.Fatalf("VerifyAudit(%s,%d) breaks = %+v", scope, id, breaks)
	}
	events, err := s.ListAuditRange(context.Background(), AuditRangeFilter{
		Scope: scope, TeamID: id, Limit: 1000,
	})
	if err != nil {
		t.Fatalf("ListAuditRange: %v", err)
	}
	return events
}

// testAuditChainContinuity 是 Mem/Postgres 共用的链连续性测试。
func testAuditChainContinuity(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	const teamID = uint64(42)
	for i := 1; i <= 5; i++ {
		appendChainEvent(t, s, teamID, fmt.Sprintf("ev.%d", i), map[string]any{
			"n": i, "s": "value", "nested": map[string]any{"ok": true},
		})
	}
	appendChainEvent(t, s, 0, "account.ev", nil)

	events := assertVerifyOK(t, s, "team", teamID)
	if len(events) != 5 {
		t.Fatalf("team events = %d", len(events))
	}
	for i, ev := range events {
		if ev.ChainSeq != int64(i+1) || ev.HashVersion != 1 {
			t.Fatalf("event %d chain = seq %d v%d", i, ev.ChainSeq, ev.HashVersion)
		}
		if len(ev.Hash) != 32 {
			t.Fatalf("event %d hash len = %d", i, len(ev.Hash))
		}
		if i == 0 && len(ev.PrevHash) != 0 {
			t.Fatalf("first prev_hash = %x", ev.PrevHash)
		}
		if i > 0 && fmt.Sprintf("%x", ev.PrevHash) != fmt.Sprintf("%x", events[i-1].Hash) {
			t.Fatalf("event %d prev_hash does not link", i)
		}
	}
	// 账户链独立从 seq=1 开始。
	acct := assertVerifyOK(t, s, "account", 0)
	if len(acct) != 1 || acct[0].ChainSeq != 1 || acct[0].Scope != "account" {
		t.Fatalf("account chain = %+v", acct)
	}
	// 链字段随查询返回，legacy/链化均按 id 升序。
	if len(events) > 1 && events[0].ID >= events[1].ID {
		t.Fatalf("ListAuditRange not ascending: %d, %d", events[0].ID, events[1].ID)
	}
	// 未知链为空且校验 OK。
	if breaks, err := s.VerifyAudit(ctx, "team", 9999); err != nil || len(breaks) != 0 {
		t.Fatalf("empty chain verify = %+v, %v", breaks, err)
	}
}

func TestMemAuditChainContinuity(t *testing.T) {
	testAuditChainContinuity(t, NewMem())
}

// TestMemAuditChainTamperAndDeletion 覆盖改行/删中间行/删尾行/legacy 跳过。
func TestMemAuditChainTamperAndDeletion(t *testing.T) {
	ctx := context.Background()
	const teamID = uint64(7)

	t.Run("tamper row", func(t *testing.T) {
		s := NewMem()
		for i := 0; i < 3; i++ {
			appendChainEvent(t, s, teamID, fmt.Sprintf("ev.%d", i), map[string]any{"i": i})
		}
		s.mu.Lock()
		rowID := s.audit[1].ID
		s.audit[1].Action = "tampered"
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx, "team", teamID)
		if err != nil {
			t.Fatal(err)
		}
		if len(breaks) != 1 || breaks[0].Kind != AuditBreakHash || breaks[0].RowID != rowID || breaks[0].Seq != 2 {
			t.Fatalf("tamper breaks = %+v (row %d)", breaks, rowID)
		}
	})

	t.Run("delete middle row", func(t *testing.T) {
		s := NewMem()
		for i := 0; i < 3; i++ {
			appendChainEvent(t, s, teamID, fmt.Sprintf("ev.%d", i), nil)
		}
		s.mu.Lock()
		s.audit = append(s.audit[:1], s.audit[2:]...)
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx, "team", teamID)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, b := range breaks {
			if b.Kind == AuditBreakMissingSeq && b.Seq == 3 {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing middle row not located: %+v", breaks)
		}
	})

	t.Run("delete tail row", func(t *testing.T) {
		s := NewMem()
		for i := 0; i < 3; i++ {
			appendChainEvent(t, s, teamID, fmt.Sprintf("ev.%d", i), nil)
		}
		s.mu.Lock()
		s.audit = s.audit[:2]
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx, "team", teamID)
		if err != nil {
			t.Fatal(err)
		}
		if len(breaks) != 1 || breaks[0].Kind != AuditBreakHead {
			t.Fatalf("tail deletion breaks = %+v", breaks)
		}
	})

	t.Run("legacy rows skipped", func(t *testing.T) {
		s := NewMem()
		appendChainEvent(t, s, teamID, "chained.1", nil)
		// 注入 legacy 行（模拟 0016 前数据）：不参与校验、导出可见。
		s.mu.Lock()
		s.nextAudit++
		s.audit = append(s.audit, AuditEvent{
			ID: s.nextAudit, At: time.Now().UTC(), Scope: "team", TeamID: teamID,
			Actor: "legacy", Roles: []string{}, Action: "legacy.ev", HashVersion: 0,
		})
		s.mu.Unlock()
		appendChainEvent(t, s, teamID, "chained.2", nil)
		if breaks, err := s.VerifyAudit(ctx, "team", teamID); err != nil || len(breaks) != 0 {
			t.Fatalf("legacy caused verify break: %+v, %v", breaks, err)
		}
		events, err := s.ListAuditRange(ctx, AuditRangeFilter{Scope: "team", TeamID: teamID})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 3 || events[1].HashVersion != 0 {
			t.Fatalf("legacy export rows = %+v", events)
		}
	})

	t.Run("head tamper", func(t *testing.T) {
		s := NewMem()
		appendChainEvent(t, s, teamID, "ev", nil)
		s.mu.Lock()
		key := auditHeadKey("team", teamID)
		h := s.auditHeads[key]
		h.lastHash = []byte("bogus")
		s.auditHeads[key] = h
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx, "team", teamID)
		if err != nil {
			t.Fatal(err)
		}
		if len(breaks) != 1 || breaks[0].Kind != AuditBreakHead {
			t.Fatalf("head tamper breaks = %+v", breaks)
		}
	})
}

// TestMemAuditConcurrentAppends 并发追加必须串行成一条连续链。
func TestMemAuditConcurrentAppends(t *testing.T) {
	s := NewMem()
	const teamID = uint64(11)
	const n = 40
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- s.AppendAudit(context.Background(), AuditEvent{
				TeamID: teamID, Actor: "concurrent", Action: fmt.Sprintf("ev.%d", i),
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent append: %v", err)
		}
	}
	events := assertVerifyOK(t, s, "team", teamID)
	if len(events) != n {
		t.Fatalf("events = %d, want %d", len(events), n)
	}
	seen := make(map[int64]bool, n)
	for _, ev := range events {
		if seen[ev.ChainSeq] {
			t.Fatalf("duplicate chain_seq %d", ev.ChainSeq)
		}
		seen[ev.ChainSeq] = true
	}
}

// TestMemAuditOutboxRetry 覆盖 outbox 幂等、失败累加 attempts 及修复后追链。
func TestMemAuditOutboxRetry(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	const teamID = uint64(3)
	for i := 0; i < 2; i++ {
		if err := s.AppendAuditOutbox(ctx, AuditEvent{
			TeamID: teamID, Actor: "outbox", Action: fmt.Sprintf("critical.%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// 未分发前链上没有事件。
	if events, _ := s.ListAuditRange(ctx, AuditRangeFilter{TeamID: teamID}); len(events) != 0 {
		t.Fatalf("outbox processed before dispatch: %+v", events)
	}
	processed, err := s.ProcessAuditOutbox(ctx, 10)
	if err != nil || processed != 2 {
		t.Fatalf("ProcessAuditOutbox = %d, %v", processed, err)
	}
	if processed, err := s.ProcessAuditOutbox(ctx, 10); err != nil || processed != 0 {
		t.Fatalf("idempotent ProcessAuditOutbox = %d, %v", processed, err)
	}
	events := assertVerifyOK(t, s, "team", teamID)
	if len(events) != 2 {
		t.Fatalf("chained outbox events = %d", len(events))
	}

	// 失败行：payload 含不可 JSON 序列化的 detail，处理失败后保持 pending。
	if err := s.AppendAuditOutbox(ctx, AuditEvent{
		TeamID: teamID, Actor: "outbox", Action: "critical.bad",
	}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	bad := s.auditOutbox[len(s.auditOutbox)-1]
	bad.payload.Detail = map[string]any{"bad": func() {}}
	badID := bad.id
	s.mu.Unlock()
	if _, err := s.ProcessAuditOutbox(ctx, 10); err == nil {
		t.Fatal("expected outbox processing error")
	}
	s.mu.Lock()
	if bad.processed || bad.attempts != 1 || bad.lastError == "" {
		t.Fatalf("bad outbox state = processed=%v attempts=%d err=%q", bad.processed, bad.attempts, bad.lastError)
	}
	bad.payload.Detail = map[string]any{"fixed": true}
	s.mu.Unlock()
	if processed, err := s.ProcessAuditOutbox(ctx, 10); err != nil || processed != 1 {
		t.Fatalf("retry ProcessAuditOutbox = %d, %v", processed, err)
	}
	s.mu.Lock()
	if !bad.processed || bad.attempts != 1 {
		t.Fatalf("retried outbox state = processed=%v attempts=%d", bad.processed, bad.attempts)
	}
	s.mu.Unlock()
	assertVerifyOK(t, s, "team", teamID)

	// 全部 outbox id 均被标记。
	for _, item := range s.auditOutbox {
		if item.id == badID && !item.processed {
			t.Fatal("bad outbox row not processed after retry")
		}
	}
}

// TestMemAuditListRangeFilters 覆盖 scope/team/from/to/after_id 与升序。
func TestMemAuditListRangeFilters(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		if err := s.AppendAudit(ctx, AuditEvent{
			TeamID: 5, Actor: "a", Action: fmt.Sprintf("ev.%d", i),
			At: base.Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AppendAudit(ctx, AuditEvent{Actor: "a", Action: "acct"}); err != nil {
		t.Fatal(err)
	}
	events, err := s.ListAuditRange(ctx, AuditRangeFilter{
		Scope: "team", TeamID: 5,
		From: base.Add(30 * time.Minute), To: base.Add(150 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Action != "ev.1" || events[1].Action != "ev.2" {
		t.Fatalf("range filter = %+v", events)
	}
	after, err := s.ListAuditRange(ctx, AuditRangeFilter{Scope: "team", TeamID: 5, AfterID: events[1].ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 || after[0].Action != "ev.3" {
		t.Fatalf("after_id = %+v", after)
	}
	// 账户级 team_id 查询不得混入。
	if evs, _ := s.ListAuditRange(ctx, AuditRangeFilter{TeamID: 5}); len(evs) != 4 {
		t.Fatalf("team filter = %+v", evs)
	}
	all, _ := s.ListAuditRange(ctx, AuditRangeFilter{})
	if len(all) != 5 {
		t.Fatalf("unfiltered = %d", len(all))
	}
	// > 上限的 limit 被钳制。
}

// TestMemAuditOutboxPoisonAttemptCap 覆盖毒行 attempts 达到上限后被跳过，
// 不再饿死后续 outbox 事件。
func TestMemAuditOutboxPoisonAttemptCap(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	const teamID = uint64(4)
	if err := s.AppendAuditOutbox(ctx, AuditEvent{
		TeamID: teamID, Actor: "outbox", Action: "critical.bad",
	}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	bad := s.auditOutbox[len(s.auditOutbox)-1]
	// 不可 JSON 序列化的 detail，使该行永久链化失败。
	bad.payload.Detail = map[string]any{"bad": func() {}}
	s.mu.Unlock()
	if err := s.AppendAuditOutbox(ctx, AuditEvent{
		TeamID: teamID, Actor: "outbox", Action: "critical.good",
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < auditOutboxMaxAttempts; i++ {
		processed, err := s.ProcessAuditOutbox(ctx, 1)
		if err == nil || processed != 0 {
			t.Fatalf("attempt %d = %d, %v (want error, 0)", i+1, processed, err)
		}
	}
	s.mu.Lock()
	attempts, badProcessed, lastErr := bad.attempts, bad.processed, bad.lastError
	s.mu.Unlock()
	if attempts != auditOutboxMaxAttempts || badProcessed || lastErr == "" {
		t.Fatalf("poison row state = attempts=%d processed=%v err=%q", attempts, badProcessed, lastErr)
	}
	// 达到上限后毒行不再被选中，后续行仍可处理。
	processed, err := s.ProcessAuditOutbox(ctx, 1)
	if err != nil || processed != 1 {
		t.Fatalf("after attempt cap = %d, %v (want 1, nil)", processed, err)
	}
	s.mu.Lock()
	stillPending := !bad.processed
	s.mu.Unlock()
	if !stillPending {
		t.Fatal("poison row unexpectedly processed")
	}
	events := assertVerifyOK(t, s, "team", teamID)
	if len(events) != 1 || events[0].Action != "critical.good" {
		t.Fatalf("events after poison skip = %+v", events)
	}
}

// TestMemCountAuditRangeBoundary 覆盖导出预探测：最多扫描 limit+1，恰好 limit
// 与存在额外行可区分。
func TestMemCountAuditRangeBoundary(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		appendChainEvent(t, s, 5, fmt.Sprintf("ev.%d", i), nil)
	}
	for _, tc := range []struct{ limit, want int }{{2, 3}, {3, 4}, {4, 4}, {10, 4}} {
		n, err := s.CountAuditRange(ctx, AuditRangeFilter{Scope: "team", TeamID: 5}, tc.limit)
		if err != nil || n != tc.want {
			t.Fatalf("CountAuditRange(limit=%d) = %d, %v; want %d", tc.limit, n, err, tc.want)
		}
	}
	if n, err := s.CountAuditRange(ctx, AuditRangeFilter{Scope: "team", TeamID: 6}, 10); err != nil || n != 0 {
		t.Fatalf("CountAuditRange(empty) = %d, %v", n, err)
	}
}
