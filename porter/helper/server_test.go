package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
)

type fakeBackend struct {
	mu         sync.Mutex
	applies    atomic.Int32
	restores   atomic.Int32
	applyErr   error
	restoreErr error
	conflicts  []string
}

func (f *fakeBackend) Name() string                    { return "fake" }
func (f *fakeBackend) Preflight(context.Context) error { return nil }
func (f *fakeBackend) Capture(context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"services":{}}`), nil
}
func (f *fakeBackend) Apply(context.Context, Target, json.RawMessage) error {
	f.applies.Add(1)
	return f.applyErr
}
func (f *fakeBackend) Restore(context.Context, Target, json.RawMessage) (RestoreReport, error) {
	f.restores.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return RestoreReport{Conflicts: append([]string(nil), f.conflicts...)}, f.restoreErr
}

type testClient struct {
	conn net.Conn
	w    *rpc.Writer
	r    *rpc.Reader
	id   uint64
}

func startServer(t *testing.T, backend Backend) (string, *Server) {
	t.Helper()
	stateDir := t.TempDir()
	token := "test-token-0123456789"
	sum := sha256.Sum256([]byte(token))
	srv, err := NewServer(serverConfig{
		stateDir:  stateDir,
		version:   "test",
		platform:  "test",
		tokenHash: sum[:],
	}, backend, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(stateDir, "helper.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
		srv.Shutdown()
	})
	return socket, srv
}

func connectClient(t *testing.T, socket, token string) *testClient {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	c := &testClient{conn: conn, w: rpc.NewWriter(conn), r: rpc.NewReader(conn), id: 1}
	t.Cleanup(func() { _ = conn.Close() })
	if token != "" {
		if _, err := c.request("hello", map[string]any{
			"protocol_version": helperProtocolVersion, "app_version": "test", "token": token,
		}); err != nil {
			t.Fatalf("hello: %v", err)
		}
	}
	return c
}

func (c *testClient) request(method string, params any) (json.RawMessage, error) {
	id := c.id
	c.id++
	if err := c.w.WriteRequest(id, method, params); err != nil {
		return nil, err
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		msg, err := c.r.Read()
		if err != nil {
			return nil, err
		}
		if msg.Kind == rpc.KindEvent {
			continue
		}
		if msg.ID != id {
			return nil, fmt.Errorf("unexpected response id %d, want %d", msg.ID, id)
		}
		if msg.Error != nil {
			return nil, errors.New(msg.Error.Code + ": " + msg.Error.Message)
		}
		return msg.Result, nil
	}
}

func testTarget() Target {
	return Target{HTTPAddr: "127.0.0.1:1081", SOCKSAddr: "127.0.0.1:1080"}
}

func TestServerEmitsSessionEvents(t *testing.T) {
	socket, srv := startServer(t, &fakeBackend{})
	c := connectClient(t, socket, "test-token-0123456789")

	// hello 响应写出后服务端才登记会话 writer，等待该步骤完成。
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.mu.Lock()
		ready := srv.sessionWriter != nil
		srv.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session writer was not registered")
		}
		time.Sleep(time.Millisecond)
	}

	srv.emitSessionEvent("screen.lock")
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	msg, err := c.r.Read()
	if err != nil {
		t.Fatal(err)
	}
	if msg.Kind != rpc.KindEvent || msg.Event != "screen.lock" {
		t.Fatalf("got kind=%v event=%q, want screen.lock event", msg.Kind, msg.Event)
	}
}

func TestServerApplyStatusAndDisconnectRestore(t *testing.T) {
	oldGrace := restoreGrace
	restoreGrace = 25 * time.Millisecond
	defer func() { restoreGrace = oldGrace }()

	backend := &fakeBackend{}
	socket, srv := startServer(t, backend)
	c := connectClient(t, socket, "test-token-0123456789")
	raw, err := c.request("apply", map[string]any{"target": testTarget()})
	if err != nil {
		t.Fatal(err)
	}
	var st helperStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.State != journalActive || st.Target == nil || st.Target.HTTPAddr != "127.0.0.1:1081" {
		t.Fatalf("status = %+v", st)
	}
	if backend.applies.Load() != 1 {
		t.Fatalf("applies = %d", backend.applies.Load())
	}
	_ = c.conn.Close()
	waitFor(t, 2*time.Second, func() bool { return backend.restores.Load() > 0 })
	waitFor(t, 2*time.Second, func() bool {
		srv.opMu.Lock()
		defer srv.opMu.Unlock()
		return srv.journal == nil
	})
}

func TestDecodeTokenFileToleratesTrailingNewline(t *testing.T) {
	token := "test-token-0123456789"
	sum := sha256.Sum256([]byte(token))
	for _, raw := range []string{
		hex.EncodeToString(sum[:]),
		hex.EncodeToString(sum[:]) + "\n",
		"  " + hex.EncodeToString(sum[:]) + " \r\n",
	} {
		got, err := decodeTokenFile([]byte(raw))
		if err != nil {
			t.Fatalf("decode %q: %v", raw, err)
		}
		if !bytes.Equal(got, sum[:]) {
			t.Fatalf("decode %q = %x, want %x", raw, got, sum)
		}
		if !validToken(token, got) {
			t.Fatalf("decoded token from %q did not validate", raw)
		}
	}
	if _, err := decodeTokenFile([]byte("not-hex\n")); err == nil {
		t.Fatal("invalid token file was accepted")
	}
}

func TestServerAcceptsTokenFileWithTrailingNewline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("peer UID authentication is unavailable on Windows")
	}
	stateDir := t.TempDir()
	tokenDir := filepath.Join(stateDir, "tokens")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	token := "test-token-0123456789"
	sum := sha256.Sum256([]byte(token))
	tokenFile := filepath.Join(tokenDir, fmt.Sprintf("%d", os.Getuid()))
	if err := os.WriteFile(tokenFile, []byte(hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(serverConfig{
		stateDir: stateDir,
		version:  "test",
		platform: "test",
		tokenDir: tokenDir,
	}, &fakeBackend{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(stateDir, "helper.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
		srv.Shutdown()
	})
	connectClient(t, socket, token)
}

func TestServerRejectsBadToken(t *testing.T) {
	backend := &fakeBackend{}
	socket, _ := startServer(t, backend)
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &testClient{conn: conn, w: rpc.NewWriter(conn), r: rpc.NewReader(conn), id: 1}
	_, err = c.request("hello", map[string]any{
		"protocol_version": helperProtocolVersion, "app_version": "test", "token": "wrong",
	})
	if err == nil {
		t.Fatal("hello with wrong token succeeded")
	}
}

func TestServerApplyRollback(t *testing.T) {
	backend := &fakeBackend{applyErr: errors.New("networksetup failed")}
	socket, srv := startServer(t, backend)
	c := connectClient(t, socket, "test-token-0123456789")
	if _, err := c.request("apply", map[string]any{"target": testTarget()}); err == nil {
		t.Fatal("apply unexpectedly succeeded")
	}
	if backend.restores.Load() != 1 {
		t.Fatalf("rollback restores = %d", backend.restores.Load())
	}
	srv.opMu.Lock()
	defer srv.opMu.Unlock()
	if srv.journal != nil {
		t.Fatalf("journal not cleared after successful rollback: %+v", srv.journal)
	}
}

func TestServerRestoreConflict(t *testing.T) {
	backend := &fakeBackend{conflicts: []string{"Wi-Fi: Web Proxy changed"}}
	socket, srv := startServer(t, backend)
	c := connectClient(t, socket, "test-token-0123456789")
	if _, err := c.request("apply", map[string]any{"target": testTarget()}); err != nil {
		t.Fatal(err)
	}
	raw, err := c.request("restore", nil)
	if err != nil {
		t.Fatal(err)
	}
	var st helperStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.State != journalConflict || len(st.Conflicts) != 1 {
		t.Fatalf("status = %+v", st)
	}
	srv.opMu.Lock()
	if srv.journal != nil {
		t.Fatalf("conflict journal was retained: %+v", srv.journal)
	}
	srv.opMu.Unlock()
	if _, err := os.Stat(filepath.Join(srv.store.path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal file still exists: %v", err)
	}

	// 冲突报告一次后清理 journal：下一次恢复不再卡住，且可以重新接管。
	raw, err = c.request("restore", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.State != statusDisabled {
		t.Fatalf("second restore state = %q, want disabled", st.State)
	}
	if _, err := c.request("apply", map[string]any{"target": testTarget()}); err != nil {
		t.Fatalf("re-apply after conflict: %v", err)
	}
}

func TestServerStartupRecovery(t *testing.T) {
	stateDir := t.TempDir()
	store := newJournalStore(stateDir)
	if err := store.Save(&Journal{
		State:    journalActive,
		Target:   testTarget(),
		Snapshot: json.RawMessage(`{"services":{}}`),
	}); err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{}
	srv, err := NewServer(serverConfig{stateDir: stateDir, version: "test", platform: "test"}, backend,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if backend.restores.Load() != 1 {
		t.Fatalf("restores = %d", backend.restores.Load())
	}
	if _, err := os.Stat(filepath.Join(stateDir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal still exists: %v", err)
	}
}

func TestServerRejectsInvalidTarget(t *testing.T) {
	socket, _ := startServer(t, &fakeBackend{})
	c := connectClient(t, socket, "test-token-0123456789")
	target := Target{HTTPAddr: "0.0.0.0:1081", SOCKSAddr: "127.0.0.1:1080"}
	if _, err := c.request("apply", map[string]any{"target": target}); err == nil {
		t.Fatal("invalid target accepted")
	}
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}
