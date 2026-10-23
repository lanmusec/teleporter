package engine

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestEventLogHandler(t *testing.T) {
	e, err := New(Settings{SocksListen: "127.0.0.1:0"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan map[string]any, 4)
	e.SetEmitter(func(event string, data any) {
		if event == "log" {
			events <- data.(map[string]any)
		}
	})

	// 在持有 e.mu 时写日志不得死锁（日志事件使用独立 emitMu）。
	e.mu.Lock()
	e.log.Info("hello", "peer", "abc")
	e.mu.Unlock()

	select {
	case ev := <-events:
		if ev["source"] != "engine" || ev["level"] != "info" {
			t.Fatalf("log event = %+v", ev)
		}
		if msg, _ := ev["message"].(string); !strings.Contains(msg, "hello") || !strings.Contains(msg, "peer=abc") {
			t.Fatalf("log message = %q", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no log event emitted")
	}
}
