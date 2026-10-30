package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func appendChainEvent(t *testing.T, s Store, action string, detail map[string]any) {
	t.Helper()
	if err := s.AppendAudit(context.Background(), AuditEvent{
		Actor: "tester", Roles: []string{"admin"},
		Method: "POST", Action: action, Target: "t", Detail: detail,
		At: time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC),
	}); err != nil {
		t.Fatalf("AppendAudit(%s): %v", action, err)
	}
}

func assertVerifyOK(t *testing.T, s Store) []AuditEvent {
	t.Helper()
	breaks, err := s.VerifyAudit(context.Background())
	if err != nil {
		t.Fatalf("VerifyAudit: %v", err)
	}
	if len(breaks) != 0 {
		t.Fatalf("VerifyAudit breaks = %+v", breaks)
	}
	events, err := s.ListAuditRange(context.Background(), AuditRangeFilter{Limit: 1000})
	if err != nil {
		t.Fatalf("ListAuditRange: %v", err)
	}
	return events
}

// testAuditChainContinuity is the global chain continuity test shared by Mem/Postgres.
func testAuditChainContinuity(t *testing.T, s Store) {
	t.Helper()
	for i := 1; i <= 5; i++ {
		appendChainEvent(t, s, fmt.Sprintf("ev.%d", i), map[string]any{
			"n": i, "s": "value", "nested": map[string]any{"ok": true},
		})
	}
	events := assertVerifyOK(t, s)
	if len(events) != 5 {
		t.Fatalf("events = %d", len(events))
	}
	for i, ev := range events {
		if ev.ChainSeq != int64(i+1) || ev.HashVersion != 2 {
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
	if len(events) > 1 && events[0].ID >= events[1].ID {
		t.Fatalf("ListAuditRange not ascending: %d, %d", events[0].ID, events[1].ID)
	}
	if breaks, err := s.VerifyAll(context.Background()); err != nil || len(breaks) != 0 {
		t.Fatalf("VerifyAll = %+v, %v", breaks, err)
	}
}

func TestMemAuditChainContinuity(t *testing.T) {
	testAuditChainContinuity(t, NewMem())
}

// TestMemAuditChainTamperAndDeletion covers row tampering/middle-row deletion/tail-row deletion/head tampering.
func TestMemAuditChainTamperAndDeletion(t *testing.T) {
	ctx := context.Background()

	t.Run("tamper row", func(t *testing.T) {
		s := NewMem()
		for i := 0; i < 3; i++ {
			appendChainEvent(t, s, fmt.Sprintf("ev.%d", i), map[string]any{"i": i})
		}
		s.mu.Lock()
		rowID := s.audit[1].ID
		s.audit[1].Action = "tampered"
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx)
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
			appendChainEvent(t, s, fmt.Sprintf("ev.%d", i), nil)
		}
		s.mu.Lock()
		s.audit = append(s.audit[:1], s.audit[2:]...)
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx)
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
			appendChainEvent(t, s, fmt.Sprintf("ev.%d", i), nil)
		}
		s.mu.Lock()
		s.audit = s.audit[:2]
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(breaks) != 1 || breaks[0].Kind != AuditBreakHead {
			t.Fatalf("tail deletion breaks = %+v", breaks)
		}
	})

	t.Run("unsupported hash version", func(t *testing.T) {
		s := NewMem()
		appendChainEvent(t, s, "chained.1", nil)
		// Simulate a pre-fix v1 row: it must not be mixed into a single v2 chain.
		s.mu.Lock()
		s.nextAudit++
		s.audit = append(s.audit, AuditEvent{
			ID: s.nextAudit, At: time.Now().UTC(), Actor: "legacy", Roles: []string{},
			Action: "legacy.ev", ChainSeq: 2, HashVersion: 1, Hash: []byte("x"),
		})
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, b := range breaks {
			if b.Kind == AuditBreakHashVersion {
				found = true
			}
		}
		if !found {
			t.Fatalf("unsupported version not reported: %+v", breaks)
		}
		if events, err := s.ListAuditRange(ctx, AuditRangeFilter{}); err != nil || len(events) != 2 {
			t.Fatalf("export rows = %+v, %v", events, err)
		}
	})

	t.Run("head tamper", func(t *testing.T) {
		s := NewMem()
		appendChainEvent(t, s, "ev", nil)
		s.mu.Lock()
		s.auditHead.lastHash = []byte("bogus")
		s.mu.Unlock()
		breaks, err := s.VerifyAudit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(breaks) != 1 || breaks[0].Kind != AuditBreakHead {
			t.Fatalf("head tamper breaks = %+v", breaks)
		}
	})
}

// TestMemAuditConcurrentAppends verifies concurrent appends are serialized into one continuous chain.
func TestMemAuditConcurrentAppends(t *testing.T) {
	s := NewMem()
	const n = 40
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- s.AppendAudit(context.Background(), AuditEvent{
				Actor: "concurrent", Action: fmt.Sprintf("ev.%d", i),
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
	events := assertVerifyOK(t, s)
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

// TestMemAuditOutboxRetry covers outbox idempotency, attempts accumulation on failure, and chaining after a fix.
func TestMemAuditOutboxRetry(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := s.AppendAuditOutbox(ctx, AuditEvent{
			Actor: "outbox", Action: fmt.Sprintf("critical.%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if events, _ := s.ListAuditRange(ctx, AuditRangeFilter{}); len(events) != 0 {
		t.Fatalf("outbox processed before dispatch: %+v", events)
	}
	processed, err := s.ProcessAuditOutbox(ctx, 10)
	if err != nil || processed != 2 {
		t.Fatalf("ProcessAuditOutbox = %d, %v", processed, err)
	}
	if processed, err := s.ProcessAuditOutbox(ctx, 10); err != nil || processed != 0 {
		t.Fatalf("idempotent ProcessAuditOutbox = %d, %v", processed, err)
	}
	if events := assertVerifyOK(t, s); len(events) != 2 {
		t.Fatalf("chained outbox events = %d", len(events))
	}

	// Failing row: the payload contains detail that cannot be JSON-encoded, so it stays pending after processing fails.
	if err := s.AppendAuditOutbox(ctx, AuditEvent{
		Actor: "outbox", Action: "critical.bad",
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
	assertVerifyOK(t, s)

	for _, item := range s.auditOutbox {
		if item.id == badID && !item.processed {
			t.Fatal("bad outbox row not processed after retry")
		}
	}
}

// TestMemAuditListRangeFilters covers from/to/after_id and ascending order.
func TestMemAuditListRangeFilters(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		if err := s.AppendAudit(ctx, AuditEvent{
			Actor: "a", Action: fmt.Sprintf("ev.%d", i),
			At: base.Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	events, err := s.ListAuditRange(ctx, AuditRangeFilter{
		From: base.Add(30 * time.Minute), To: base.Add(150 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Action != "ev.1" || events[1].Action != "ev.2" {
		t.Fatalf("range filter = %+v", events)
	}
	after, err := s.ListAuditRange(ctx, AuditRangeFilter{AfterID: events[1].ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 1 || after[0].Action != "ev.3" {
		t.Fatalf("after_id = %+v", after)
	}
	if all, _ := s.ListAuditRange(ctx, AuditRangeFilter{}); len(all) != 4 {
		t.Fatalf("unfiltered = %d", len(all))
	}

	// ListAudit: actor/action/beforeID filtering + descending id.
	if err := s.AppendAudit(ctx, AuditEvent{Actor: "other", Action: "audit.export"}); err != nil {
		t.Fatal(err)
	}
	filtered, err := s.ListAudit(ctx, AuditFilter{Actor: "other", Action: "audit.export"})
	if err != nil || len(filtered) != 1 || filtered[0].Action != "audit.export" {
		t.Fatalf("ListAudit filter = %+v, %v", filtered, err)
	}
	desc, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil || len(desc) != 5 || desc[0].ID <= desc[1].ID {
		t.Fatalf("ListAudit order = %+v, %v", desc, err)
	}
	older, err := s.ListAudit(ctx, AuditFilter{BeforeID: desc[0].ID})
	if err != nil || len(older) != 4 {
		t.Fatalf("ListAudit beforeID = %+v, %v", older, err)
	}
}

// TestMemAuditOutboxPoisonAttemptCap covers poison rows being skipped once
// attempts reach the cap, so later outbox events are no longer starved.
func TestMemAuditOutboxPoisonAttemptCap(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	if err := s.AppendAuditOutbox(ctx, AuditEvent{
		Actor: "outbox", Action: "critical.bad",
	}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	bad := s.auditOutbox[len(s.auditOutbox)-1]
	bad.payload.Detail = map[string]any{"bad": func() {}}
	s.mu.Unlock()
	if err := s.AppendAuditOutbox(ctx, AuditEvent{
		Actor: "outbox", Action: "critical.good",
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
	events := assertVerifyOK(t, s)
	if len(events) != 1 || events[0].Action != "critical.good" {
		t.Fatalf("events after poison skip = %+v", events)
	}
}

// TestMemCountAuditRangeBoundary covers the export pre-probe: at most limit+1
// rows are scanned, so exactly limit is distinguishable from extra rows.
func TestMemCountAuditRangeBoundary(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		appendChainEvent(t, s, fmt.Sprintf("ev.%d", i), nil)
	}
	for _, tc := range []struct{ limit, want int }{{2, 3}, {3, 4}, {4, 4}, {10, 4}} {
		n, err := s.CountAuditRange(ctx, AuditRangeFilter{}, tc.limit)
		if err != nil || n != tc.want {
			t.Fatalf("CountAuditRange(limit=%d) = %d, %v; want %d", tc.limit, n, err, tc.want)
		}
	}
	if n, err := s.CountAuditRange(ctx, AuditRangeFilter{From: time.Now().Add(time.Hour)}, 10); err != nil || n != 0 {
		t.Fatalf("CountAuditRange(empty) = %d, %v", n, err)
	}
}
