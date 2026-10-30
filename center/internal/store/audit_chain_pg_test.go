package store

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"
)

func truncateAuditTables(t *testing.T, p *Postgres) {
	t.Helper()
	if _, err := p.db.ExecContext(context.Background(),
		`TRUNCATE teleporter_audit, teleporter_audit_heads, teleporter_audit_outbox RESTART IDENTITY`); err != nil {
		t.Fatalf("truncate audit tables: %v", err)
	}
}

func TestPostgresAuditChain(t *testing.T) {
	ctx := context.Background()
	p, err := NewPostgres(ctx, pgDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()

	t.Run("continuity", func(t *testing.T) {
		truncateAuditTables(t, p)
		testAuditChainContinuity(t, p)
		if breaks, err := p.VerifyAll(ctx); err != nil || len(breaks) != 0 {
			t.Fatalf("VerifyAll = %+v, %v", breaks, err)
		}
	})

	t.Run("tamper row", func(t *testing.T) {
		truncateAuditTables(t, p)
		for i := 0; i < 3; i++ {
			appendChainEvent(t, p, fmt.Sprintf("ev.%d", i), map[string]any{"i": i})
		}
		var rowID uint64
		if err := p.db.QueryRowContext(ctx,
			`SELECT id FROM teleporter_audit WHERE chain_seq=2`).Scan(&rowID); err != nil {
			t.Fatal(err)
		}
		if _, err := p.db.ExecContext(ctx,
			`UPDATE teleporter_audit SET action='tampered' WHERE id=$1`, rowID); err != nil {
			t.Fatal(err)
		}
		breaks, err := p.VerifyAudit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(breaks) != 1 || breaks[0].Kind != AuditBreakHash || breaks[0].RowID != rowID {
			t.Fatalf("tamper breaks = %+v (row %d)", breaks, rowID)
		}
	})

	t.Run("delete middle row", func(t *testing.T) {
		truncateAuditTables(t, p)
		for i := 0; i < 3; i++ {
			appendChainEvent(t, p, fmt.Sprintf("ev.%d", i), nil)
		}
		if _, err := p.db.ExecContext(ctx,
			`DELETE FROM teleporter_audit WHERE chain_seq=2`); err != nil {
			t.Fatal(err)
		}
		breaks, err := p.VerifyAudit(ctx)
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
		truncateAuditTables(t, p)
		for i := 0; i < 3; i++ {
			appendChainEvent(t, p, fmt.Sprintf("ev.%d", i), nil)
		}
		if _, err := p.db.ExecContext(ctx,
			`DELETE FROM teleporter_audit WHERE chain_seq=3`); err != nil {
			t.Fatal(err)
		}
		breaks, err := p.VerifyAudit(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(breaks) != 1 || breaks[0].Kind != AuditBreakHead {
			t.Fatalf("tail deletion breaks = %+v", breaks)
		}
	})

	t.Run("unsupported hash version", func(t *testing.T) {
		truncateAuditTables(t, p)
		appendChainEvent(t, p, "ev.1", nil)
		if _, err := p.db.ExecContext(ctx, `
			INSERT INTO teleporter_audit
				(at, actor, roles, method, action, target, detail, ip, hash_version, chain_seq)
			VALUES (now(), 'legacy', '[]', 'POST', 'legacy.ev', 't', '{}', '', 1, 2)`); err != nil {
			t.Fatal(err)
		}
		breaks, err := p.VerifyAudit(ctx)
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
	})

	t.Run("concurrent appends", func(t *testing.T) {
		truncateAuditTables(t, p)
		const n = 25
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				errs <- p.AppendAudit(ctx, AuditEvent{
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
		events := assertVerifyOK(t, p)
		if len(events) != n {
			t.Fatalf("events = %d, want %d", len(events), n)
		}
		var seqs, rows int
		if err := p.db.QueryRowContext(ctx, `
			SELECT COUNT(DISTINCT chain_seq), COUNT(*) FROM teleporter_audit
			WHERE chain_seq IS NOT NULL`).Scan(&seqs, &rows); err != nil {
			t.Fatal(err)
		}
		if seqs != n || rows != n {
			t.Fatalf("chain seqs=%d rows=%d, want %d", seqs, rows, n)
		}
	})

	t.Run("outbox retry and idempotency", func(t *testing.T) {
		truncateAuditTables(t, p)
		for i := 0; i < 2; i++ {
			if err := p.AppendAuditOutbox(ctx, AuditEvent{
				Actor: "outbox", Action: fmt.Sprintf("critical.%d", i),
			}); err != nil {
				t.Fatal(err)
			}
		}
		if events, _ := p.ListAuditRange(ctx, AuditRangeFilter{}); len(events) != 0 {
			t.Fatalf("outbox processed before dispatch: %+v", events)
		}
		processed, err := p.ProcessAuditOutbox(ctx, 10)
		if err != nil || processed != 2 {
			t.Fatalf("ProcessAuditOutbox = %d, %v", processed, err)
		}
		if processed, err := p.ProcessAuditOutbox(ctx, 10); err != nil || processed != 0 {
			t.Fatalf("idempotent ProcessAuditOutbox = %d, %v", processed, err)
		}
		if events := assertVerifyOK(t, p); len(events) != 2 {
			t.Fatalf("chained outbox events = %d", len(events))
		}

		// Invalid roles type → decode failure: attempts+1, last_error set, stays pending.
		var badID uint64
		if err := p.db.QueryRowContext(ctx, `
			INSERT INTO teleporter_audit_outbox (payload)
			VALUES ('{"actor":"bad","roles":5}'::jsonb)
			RETURNING id`).Scan(&badID); err != nil {
			t.Fatal(err)
		}
		if processed, err := p.ProcessAuditOutbox(ctx, 10); err == nil || processed != 0 {
			t.Fatalf("bad outbox process = %d, %v (want error)", processed, err)
		}
		var (
			attempts    int
			lastError   string
			processedAt sql.NullTime
		)
		if err := p.db.QueryRowContext(ctx, `
			SELECT attempts, last_error, processed_at FROM teleporter_audit_outbox WHERE id=$1`, badID).
			Scan(&attempts, &lastError, &processedAt); err != nil {
			t.Fatal(err)
		}
		if attempts != 1 || lastError == "" || processedAt.Valid {
			t.Fatalf("bad outbox state = attempts=%d err=%q processed=%v", attempts, lastError, processedAt.Valid)
		}
		if _, err := p.db.ExecContext(ctx, `
			UPDATE teleporter_audit_outbox
			SET payload='{"actor":"fixed","action":"fixed"}'::jsonb
			WHERE id=$1`, badID); err != nil {
			t.Fatal(err)
		}
		if processed, err := p.ProcessAuditOutbox(ctx, 10); err != nil || processed != 1 {
			t.Fatalf("retry outbox = %d, %v", processed, err)
		}
		if events := assertVerifyOK(t, p); len(events) != 3 {
			t.Fatalf("events after retry = %d", len(events))
		}
		if err := p.db.QueryRowContext(ctx, `
			SELECT attempts FROM teleporter_audit_outbox WHERE id=$1`, badID).Scan(&attempts); err != nil {
			t.Fatal(err)
		}
		if attempts != 1 {
			t.Fatalf("attempts after retry = %d", attempts)
		}
	})

	t.Run("outbox poison attempt cap", func(t *testing.T) {
		truncateAuditTables(t, p)
		var badID uint64
		if err := p.db.QueryRowContext(ctx, `
			INSERT INTO teleporter_audit_outbox (payload)
			VALUES ('{"actor":"bad","roles":5}'::jsonb)
			RETURNING id`).Scan(&badID); err != nil {
			t.Fatal(err)
		}
		if err := p.AppendAuditOutbox(ctx, AuditEvent{
			Actor: "outbox", Action: "critical.good",
		}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < auditOutboxMaxAttempts; i++ {
			processed, err := p.ProcessAuditOutbox(ctx, 1)
			if err == nil || processed != 0 {
				t.Fatalf("attempt %d = %d, %v (want error, 0)", i+1, processed, err)
			}
		}
		var (
			attempts    int
			lastError   string
			processedAt sql.NullTime
		)
		if err := p.db.QueryRowContext(ctx, `
			SELECT attempts, last_error, processed_at FROM teleporter_audit_outbox WHERE id=$1`, badID).
			Scan(&attempts, &lastError, &processedAt); err != nil {
			t.Fatal(err)
		}
		if attempts != auditOutboxMaxAttempts || lastError == "" || processedAt.Valid {
			t.Fatalf("poison row state = attempts=%d err=%q processed=%v", attempts, lastError, processedAt.Valid)
		}
		processed, err := p.ProcessAuditOutbox(ctx, 1)
		if err != nil || processed != 1 {
			t.Fatalf("after attempt cap = %d, %v (want 1, nil)", processed, err)
		}
		if events := assertVerifyOK(t, p); len(events) != 1 || events[0].Action != "critical.good" {
			t.Fatalf("events after poison skip = %+v", events)
		}
		if err := p.db.QueryRowContext(ctx, `
			SELECT attempts FROM teleporter_audit_outbox WHERE id=$1`, badID).Scan(&attempts); err != nil {
			t.Fatal(err)
		}
		if attempts != auditOutboxMaxAttempts {
			t.Fatalf("poison attempts after skip = %d", attempts)
		}
	})

	t.Run("range filters", func(t *testing.T) {
		truncateAuditTables(t, p)
		base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		for i := 0; i < 4; i++ {
			if err := p.AppendAudit(ctx, AuditEvent{
				Actor: "a", Action: fmt.Sprintf("ev.%d", i),
				At: base.Add(time.Duration(i) * time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
		}
		events, err := p.ListAuditRange(ctx, AuditRangeFilter{
			From: base.Add(30 * time.Minute), To: base.Add(150 * time.Minute),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 2 || events[0].Action != "ev.1" || events[1].Action != "ev.2" {
			t.Fatalf("range filter = %+v", events)
		}
		after, err := p.ListAuditRange(ctx, AuditRangeFilter{AfterID: events[1].ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(after) != 1 || after[0].Action != "ev.3" {
			t.Fatalf("after_id = %+v", after)
		}
		for _, tc := range []struct{ limit, want int }{{2, 3}, {3, 4}, {4, 4}, {10, 4}} {
			n, err := p.CountAuditRange(ctx, AuditRangeFilter{}, tc.limit)
			if err != nil || n != tc.want {
				t.Fatalf("CountAuditRange(limit=%d) = %d, %v; want %d", tc.limit, n, err, tc.want)
			}
		}
		if n, err := p.CountAuditRange(ctx, AuditRangeFilter{From: time.Now().Add(time.Hour)}, 10); err != nil || n != 0 {
			t.Fatalf("CountAuditRange(empty) = %d, %v", n, err)
		}
	})
}
