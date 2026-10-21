package registry

import (
	"context"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

// TestAuditOutboxDispatcher 验证后台分发器启动即追赶 pending 事件并优雅退出。
func TestAuditOutboxDispatcher(t *testing.T) {
	st := store.NewMem()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := st.AppendAuditOutbox(ctx, store.AuditEvent{
		TeamID: 9, Actor: "dispatcher", Action: "team.delete", Target: "team:9",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAuditOutbox(ctx, store.AuditEvent{
		Scope: "platform", Actor: "dispatcher", Action: "platform.team.suspend",
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runAuditOutboxDispatcher(ctx, st, testLogger())
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		teamEvents, err := st.ListAuditRange(ctx, store.AuditRangeFilter{Scope: "team", TeamID: 9})
		if err != nil {
			t.Fatal(err)
		}
		platformEvents, err := st.ListAuditRange(ctx, store.AuditRangeFilter{Scope: "platform"})
		if err != nil {
			t.Fatal(err)
		}
		if len(teamEvents) == 1 && len(platformEvents) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dispatcher did not drain outbox: team=%d platform=%d", len(teamEvents), len(platformEvents))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if breaks, err := st.VerifyAll(ctx); err != nil || len(breaks) != 0 {
		t.Fatalf("VerifyAll after dispatch = %+v, %v", breaks, err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatcher did not stop on context cancel")
	}
}
