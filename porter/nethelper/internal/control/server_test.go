package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

const testToken = "test-token"

func testConfig(t *testing.T) Config {
	t.Helper()
	sum := sha256.Sum256([]byte(testToken))
	return Config{
		StateDir:          t.TempDir(),
		Version:           "test",
		Platform:          "test",
		Auth:              AuthConfig{TokenHash: sum[:]},
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		HeartbeatTimeout:  2 * time.Second,
		RestoreGrace:      2 * time.Second,
		OperationTimeout:  2 * time.Second,
		ReconcileInterval: time.Hour,
	}
}

func validConfig() model.Config {
	return model.Config{
		SocksAddr:   "127.0.0.1:1080",
		EgressCIDRs: []string{"10.10.0.0/16"},
		UDPEnabled:  true,
		DNSFallback: true,
		DNSSuffixes: []string{".Corp.LAN"},
	}
}

func TestServerHelloApplyRestore(t *testing.T) {
	backend := &fakeBackend{}
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	hello := client.hello(t, testToken)
	if hello.Version != "test" || hello.ProtocolVersion != model.ProtocolVersion {
		t.Fatalf("unexpected hello: %+v", hello)
	}
	if hello.TunAddress != model.TUNAddress || hello.FakeIPCIDR != model.FakeIPCIDR || hello.MTU != model.MTU {
		t.Fatalf("unexpected fixed values: %+v", hello)
	}
	if hello.DNSAddr != "198.18.0.2:53" {
		t.Fatalf("unexpected DNS address: %s", hello.DNSAddr)
	}

	st := decodeStatus(t, client.callOK(t, "status", nil))
	if st.State != statusDisabled {
		t.Fatalf("expected disabled, got %s", st.State)
	}

	st = decodeStatus(t, client.callOK(t, "apply", validConfig()))
	if st.State != stateActive || st.Interface != "tun-test" {
		t.Fatalf("unexpected active status: %+v", st)
	}
	if st.Config == nil || st.Config.SocksAddr != "127.0.0.1:1080" {
		t.Fatalf("missing canonical config: %+v", st.Config)
	}
	if len(st.Config.DNSSuffixes) != 1 || st.Config.DNSSuffixes[0] != "corp.lan" {
		t.Fatalf("suffix not normalized: %+v", st.Config.DNSSuffixes)
	}
	if backend.applyCalls() != 1 || backend.snapshotCalls() != 1 {
		t.Fatalf("unexpected backend calls: apply=%d snapshot=%d", backend.applyCalls(), backend.snapshotCalls())
	}
	if srv.journal == nil || srv.journal.State != stateActive {
		t.Fatalf("journal not active: %+v", srv.journal)
	}

	st = decodeStatus(t, client.callOK(t, "restore", nil))
	if st.State != statusDisabled {
		t.Fatalf("expected disabled after restore, got %s", st.State)
	}
	if backend.restoreCalls() != 1 {
		t.Fatalf("expected one restore, got %d", backend.restoreCalls())
	}
	if srv.journal != nil {
		t.Fatal("journal should be cleared")
	}
	if _, err := os.Stat(filepath.Join(srv.cfg.StateDir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file should not exist: %v", err)
	}
}

func TestServerRejectsUnauthorizedAndProtocolMismatch(t *testing.T) {
	backend := &fakeBackend{}
	_, addr := startTestServer(t, backend, testConfig(t))

	bad := dialTestServer(t, addr)
	_, rpcErr := bad.call(t, "hello", map[string]any{
		"protocol_version": model.ProtocolVersion,
		"token":            "wrong",
	})
	if rpcErr == nil || rpcErr.Code != "unauthorized" {
		t.Fatalf("expected unauthorized, got %+v", rpcErr)
	}

	mismatch := dialTestServer(t, addr)
	_, rpcErr = mismatch.call(t, "hello", map[string]any{
		"protocol_version": "999",
		"token":            testToken,
	})
	if rpcErr == nil || rpcErr.Code != "protocol_mismatch" {
		t.Fatalf("expected protocol_mismatch, got %+v", rpcErr)
	}
}

func TestServerSingleSessionAndReconnect(t *testing.T) {
	backend := &fakeBackend{}
	cfg := testConfig(t)
	cfg.RestoreGrace = 200 * time.Millisecond
	srv, addr := startTestServer(t, backend, cfg)
	first := dialTestServer(t, addr)
	first.hello(t, testToken)

	second := dialTestServer(t, addr)
	_, rpcErr := second.call(t, "hello", map[string]any{
		"protocol_version": model.ProtocolVersion,
		"token":            testToken,
	})
	if rpcErr == nil || rpcErr.Code != "busy" {
		t.Fatalf("expected busy, got %+v", rpcErr)
	}

	first.close()
	waitFor(t, 2*time.Second, func() bool {
		probe := dialTestServer(t, addr)
		defer probe.close()
		_, err := probe.call(t, "hello", map[string]any{
			"protocol_version": model.ProtocolVersion,
			"token":            testToken,
		})
		return err == nil
	})
	if srv.journal != nil {
		t.Fatal("journal changed without apply")
	}
}

func TestServerHeartbeatLeaseRestoresAndClearsJournal(t *testing.T) {
	backend := &fakeBackend{}
	cfg := testConfig(t)
	cfg.HeartbeatTimeout = 100 * time.Millisecond
	cfg.RestoreGrace = 30 * time.Millisecond
	srv, addr := startTestServer(t, backend, cfg)
	client := dialTestServer(t, addr)
	client.hello(t, testToken)
	st := decodeStatus(t, client.callOK(t, "apply", validConfig()))
	if st.State != stateActive {
		t.Fatalf("expected active, got %s", st.State)
	}

	// Stay connected but stop heartbeating. The lease must close the session
	// and the backend must restore without another client request.
	waitFor(t, 3*time.Second, func() bool {
		return backend.restoreCalls() == 1
	})
	waitFor(t, 2*time.Second, func() bool {
		return srv.status().State == statusDisabled
	})
	if srv.journal != nil {
		t.Fatal("journal should be cleared after lease restore")
	}
}

func TestServerApplyFailureRollsBack(t *testing.T) {
	backend := &fakeBackend{applyErr: errors.New("route table rejected")}
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	client.hello(t, testToken)

	_, rpcErr := client.call(t, "apply", validConfig())
	if rpcErr == nil || rpcErr.Code != "apply_failed" {
		t.Fatalf("expected apply_failed, got %+v", rpcErr)
	}
	if backend.restoreCalls() != 0 {
		t.Fatal("backend reported no partial state; restore should not be called")
	}
	if srv.journal != nil {
		t.Fatal("journal should be cleared after clean failure")
	}
	if st := decodeStatus(t, client.callOK(t, "status", nil)); st.State != statusDisabled {
		t.Fatalf("expected disabled, got %s", st.State)
	}
}

func TestServerApplyPartialFailureCreatesConflictAndRestoreRetryClears(t *testing.T) {
	partial := &AppliedState{Interface: "tun-test", Routes: []string{"10.10.0.0/16"}}
	backend := &fakeBackend{applyErr: errors.New("dns failed"), applyPartial: partial}
	backend.setRestoreConflicts([]string{"DNS still points at another server"})
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	client.hello(t, testToken)

	_, rpcErr := client.call(t, "apply", validConfig())
	if rpcErr == nil || rpcErr.Code != "apply_failed" {
		t.Fatalf("expected apply_failed, got %+v", rpcErr)
	}
	if backend.restoreCalls() != 1 {
		t.Fatalf("expected rollback attempt, got %d", backend.restoreCalls())
	}
	st := decodeStatus(t, client.callOK(t, "status", nil))
	if st.State != stateConflict {
		t.Fatalf("expected conflict after incomplete rollback, got %s", st.State)
	}
	if srv.journal == nil {
		t.Fatal("journal must be kept for a conflict")
	}
	_, rpcErr = client.call(t, "apply", validConfig())
	if rpcErr == nil || rpcErr.Code != "restore_required" {
		t.Fatalf("expected restore_required, got %+v", rpcErr)
	}

	st = decodeStatus(t, client.callOK(t, "restore", nil))
	if st.State != stateConflict || len(st.Conflicts) != 1 {
		t.Fatalf("expected restore conflict, got %+v", st)
	}
	if srv.journal == nil {
		t.Fatal("conflict journal must be kept")
	}

	backend.setRestoreConflicts(nil)
	st = decodeStatus(t, client.callOK(t, "restore", nil))
	if st.State != statusDisabled {
		t.Fatalf("expected disabled after successful retry, got %s", st.State)
	}
	if srv.journal != nil {
		t.Fatal("journal should be cleared")
	}
}

func TestServerUpdateUsesRouteDiffAndKeepsSnapshot(t *testing.T) {
	backend := &fakeBackend{}
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	client.hello(t, testToken)
	first := validConfig()
	if st := decodeStatus(t, client.callOK(t, "apply", first)); st.State != stateActive {
		t.Fatalf("expected active, got %s", st.State)
	}
	firstApplied := backend.lastApplied()

	second := validConfig()
	second.EgressCIDRs = []string{"10.20.0.0/16"}
	st := decodeStatus(t, client.callOK(t, "apply", second))
	if st.State != stateActive || st.Config == nil || st.Config.EgressCIDRs[0] != "10.20.0.0/16" {
		t.Fatalf("update not active: %+v", st)
	}
	if backend.snapshotCalls() != 1 {
		t.Fatalf("update must not capture a new external snapshot, got %d", backend.snapshotCalls())
	}
	prev := backend.lastPrevious()
	if prev == nil || prev.Interface != firstApplied.Interface {
		t.Fatalf("previous applied state not passed to backend: %+v", prev)
	}
	if srv.journal == nil || srv.journal.Snapshot == nil {
		t.Fatal("journal snapshot missing")
	}
}

func TestServerUpdateFailureWithoutPartialKeepsPrevious(t *testing.T) {
	backend := &fakeBackend{}
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	client.hello(t, testToken)
	if st := decodeStatus(t, client.callOK(t, "apply", validConfig())); st.State != stateActive {
		t.Fatalf("expected active, got %s", st.State)
	}

	backend.setApplyError(errors.New("new route conflicts"), nil)
	second := validConfig()
	second.EgressCIDRs = []string{"10.30.0.0/16"}
	_, rpcErr := client.call(t, "apply", second)
	if rpcErr == nil || rpcErr.Code != "apply_failed" {
		t.Fatalf("expected apply_failed, got %+v", rpcErr)
	}
	st := decodeStatus(t, client.callOK(t, "status", nil))
	if st.State != stateActive {
		t.Fatalf("expected previous active state, got %s", st.State)
	}
	if st.Config == nil || st.Config.EgressCIDRs[0] != "10.10.0.0/16" {
		t.Fatalf("previous config not restored: %+v", st.Config)
	}
	if srv.journal == nil || srv.journal.State != stateActive {
		t.Fatalf("journal should remain active: %+v", srv.journal)
	}
}

func TestServerUpdatePartialFailureCreatesConflict(t *testing.T) {
	backend := &fakeBackend{}
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	client.hello(t, testToken)
	if st := decodeStatus(t, client.callOK(t, "apply", validConfig())); st.State != stateActive {
		t.Fatalf("expected active, got %s", st.State)
	}

	partial := &AppliedState{Interface: "tun-test", Routes: []string{"10.30.0.0/16"}}
	backend.setApplyError(errors.New("dns failed"), partial)
	second := validConfig()
	second.EgressCIDRs = []string{"10.30.0.0/16"}
	_, rpcErr := client.call(t, "apply", second)
	if rpcErr == nil {
		t.Fatal("expected update error")
	}
	st := decodeStatus(t, client.callOK(t, "status", nil))
	if st.State != stateConflict {
		t.Fatalf("expected conflict, got %s", st.State)
	}
	if srv.journal == nil || srv.journal.Applied == nil || len(srv.journal.Applied.Routes) != 1 {
		t.Fatalf("partial applied state not journaled: %+v", srv.journal)
	}
}

func TestServerRestoreConflictKeepsJournalUntilRetry(t *testing.T) {
	backend := &fakeBackend{}
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	client.hello(t, testToken)
	if st := decodeStatus(t, client.callOK(t, "apply", validConfig())); st.State != stateActive {
		t.Fatalf("expected active, got %s", st.State)
	}

	backend.setRestoreConflicts([]string{"DNS was changed"})
	st := decodeStatus(t, client.callOK(t, "restore", nil))
	if st.State != stateConflict || len(st.Conflicts) != 1 {
		t.Fatalf("expected conflict status, got %+v", st)
	}
	if srv.journal == nil {
		t.Fatal("conflict journal must be kept")
	}
	if _, err := os.Stat(filepath.Join(srv.cfg.StateDir, "state.json")); err != nil {
		t.Fatalf("conflict journal missing on disk: %v", err)
	}
	_, rpcErr := client.call(t, "apply", validConfig())
	if rpcErr == nil || rpcErr.Code != "restore_required" {
		t.Fatalf("expected restore_required, got %+v", rpcErr)
	}

	backend.setRestoreConflicts(nil)
	st = decodeStatus(t, client.callOK(t, "restore", nil))
	if st.State != statusDisabled {
		t.Fatalf("expected disabled, got %s", st.State)
	}
	if srv.journal != nil {
		t.Fatal("journal should be cleared after retry")
	}
}

func TestServerRecoveryRestoresJournalBeforeServing(t *testing.T) {
	cfg := testConfig(t)
	first := &fakeBackend{}
	srv1, err := NewServer(cfg, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv1.apply(context.Background(), validConfig()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if srv1.journal == nil {
		t.Fatal("expected active journal")
	}

	second := &fakeBackend{}
	srv2, err := NewServer(cfg, second)
	if err != nil {
		t.Fatal(err)
	}
	if srv2.journal == nil || srv2.journal.State != stateActive {
		t.Fatalf("journal not loaded: %+v", srv2.journal)
	}
	if err := srv2.Recover(context.Background()); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if second.restoreCalls() != 1 {
		t.Fatalf("expected recovery restore, got %d", second.restoreCalls())
	}
	if srv2.journal != nil {
		t.Fatal("journal should be cleared after recovery")
	}
	if st := srv2.status(); st.State != statusDisabled {
		t.Fatalf("expected disabled, got %s", st.State)
	}
}

func TestServerRecoveryRestoresApplyingJournal(t *testing.T) {
	cfg := testConfig(t)
	store := newJournalStore(cfg.StateDir)
	norm, err := model.ParseConfig(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	journal := &Journal{
		Version:   journalVersion,
		State:     stateApplying,
		Config:    norm.Config,
		Snapshot:  json.RawMessage(`{"dns":["192.0.2.53"]}`),
		UpdatedAt: time.Now().UnixMilli(),
	}
	if err := store.Save(journal); err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{}
	srv, err := NewServer(cfg, backend)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Recover(context.Background()); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if backend.restoreCalls() != 1 {
		t.Fatalf("expected recovery restore, got %d", backend.restoreCalls())
	}
	if got := backend.lastRestoreApplied(); got != nil {
		t.Fatalf("applying journal has no applied state, got %+v", got)
	}
	if srv.journal != nil {
		t.Fatal("journal should be cleared")
	}
}

func TestServerReconcileConflict(t *testing.T) {
	base := &fakeBackend{}
	backend := &checkingBackend{fakeBackend: base}
	cfg := testConfig(t)
	cfg.ReconcileInterval = 30 * time.Millisecond
	backend.setCheckConflicts([]string{"route 10.10.0.0/16 was deleted"})
	srv, addr := startTestServer(t, backend, cfg)
	client := dialTestServer(t, addr)
	client.hello(t, testToken)
	if st := decodeStatus(t, client.callOK(t, "apply", validConfig())); st.State != stateActive {
		t.Fatalf("expected active, got %s", st.State)
	}

	waitFor(t, 2*time.Second, func() bool {
		return srv.status().State == stateConflict
	})
	if srv.journal == nil || len(srv.journal.Conflicts) != 1 {
		t.Fatalf("conflict not journaled: %+v", srv.journal)
	}
	_, rpcErr := client.call(t, "apply", validConfig())
	if rpcErr == nil || rpcErr.Code != "restore_required" {
		t.Fatalf("expected restore_required, got %+v", rpcErr)
	}
}

func TestServerRejectsInvalidApplyConfig(t *testing.T) {
	backend := &fakeBackend{}
	srv, addr := startTestServer(t, backend, testConfig(t))
	client := dialTestServer(t, addr)
	client.hello(t, testToken)

	_, rpcErr := client.call(t, "apply", map[string]any{
		"socks_addr":   "127.0.0.1:1080",
		"egress_cidrs": []string{"10.0.0.0/8"},
		"unknown":      true,
	})
	if rpcErr == nil || rpcErr.Code != "invalid_params" {
		t.Fatalf("expected invalid_params for unknown field, got %+v", rpcErr)
	}

	bad := validConfig()
	bad.EgressCIDRs = []string{"0.0.0.0/0"}
	_, rpcErr = client.call(t, "apply", bad)
	if rpcErr == nil || rpcErr.Code != "invalid_config" {
		t.Fatalf("expected invalid_config, got %+v", rpcErr)
	}
	if backend.applyCalls() != 0 {
		t.Fatal("backend must not be called for invalid config")
	}
	if srv.journal != nil {
		t.Fatal("no journal for rejected config")
	}

	_, rpcErr = client.call(t, "unknown", nil)
	if rpcErr == nil || rpcErr.Code != "unknown_method" {
		t.Fatalf("expected unknown_method, got %+v", rpcErr)
	}
}

func TestAuthTokenDirUsesPeerIdentity(t *testing.T) {
	dir := t.TempDir()
	token := "peer-token"
	sum := sha256.Sum256([]byte(token))
	if err := os.WriteFile(filepath.Join(dir, "501"), []byte(hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	auth := AuthConfig{
		TokenDir: dir,
		PeerID:   func(net.Conn) (string, bool) { return "501", true },
	}
	if _, err := auth.authenticate(nil, token); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if _, err := auth.authenticate(nil, "wrong"); err == nil {
		t.Fatal("expected bad token rejection")
	}
	auth.PeerID = func(net.Conn) (string, bool) { return "../escape", true }
	if _, err := auth.authenticate(nil, token); err == nil {
		t.Fatal("expected invalid peer identity rejection")
	}
}

func TestJournalStoreRejectsInvalidState(t *testing.T) {
	dir := t.TempDir()
	store := newJournalStore(dir)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"version":1,"state":"active"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("expected invalid journal rejection")
	}
}

type fakeBackend struct {
	mu sync.Mutex

	preflightErr error
	snapshotErr  error

	applyErr     error
	applyPartial *AppliedState

	restoreErr       error
	restoreConflicts []string

	snapshot []byte
	applied  *AppliedState

	preflightN int
	snapshotN  int
	applyN     int
	restoreN   int

	lastCfg           *model.Normalized
	lastPrev          *AppliedState
	lastRestoreCfg    model.Config
	lastRestoreSnap   json.RawMessage
	lastRestoreActual *AppliedState
}

func (b *fakeBackend) Preflight(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.preflightN++
	return b.preflightErr
}

func (b *fakeBackend) Snapshot(context.Context, *model.Normalized) (json.RawMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.snapshotN++
	if b.snapshotErr != nil {
		return nil, b.snapshotErr
	}
	if len(b.snapshot) == 0 {
		return json.RawMessage(`{"dns":["192.0.2.53"]}`), nil
	}
	return append(json.RawMessage(nil), b.snapshot...), nil
}

func (b *fakeBackend) Apply(_ context.Context, cfg *model.Normalized, previous *AppliedState) (*AppliedState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.applyN++
	b.lastCfg = cfg
	b.lastPrev = cloneApplied(previous)
	if b.applyErr != nil {
		if b.applyPartial == nil {
			return nil, b.applyErr
		}
		b.applied = cloneApplied(b.applyPartial)
		return cloneApplied(b.applyPartial), b.applyErr
	}
	b.applied = &AppliedState{
		Interface: "tun-test",
		Routes:    append([]string(nil), cfg.Config.EgressCIDRs...),
		DNS:       []string{model.DNSAddress},
		Details:   json.RawMessage(`{"datapath":"fake"}`),
	}
	return cloneApplied(b.applied), nil
}

func (b *fakeBackend) Restore(_ context.Context, cfg model.Config, snapshot json.RawMessage, applied *AppliedState) (RestoreResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.restoreN++
	b.lastRestoreCfg = cfg
	b.lastRestoreSnap = append(json.RawMessage(nil), snapshot...)
	b.lastRestoreActual = cloneApplied(applied)
	if b.restoreErr != nil {
		return RestoreResult{}, b.restoreErr
	}
	if len(b.restoreConflicts) > 0 {
		b.applied = nil
		return RestoreResult{Conflicts: append([]string(nil), b.restoreConflicts...)}, nil
	}
	b.applied = nil
	return RestoreResult{}, nil
}

func (b *fakeBackend) applyCalls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.applyN
}

func (b *fakeBackend) snapshotCalls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshotN
}

func (b *fakeBackend) restoreCalls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.restoreN
}

func (b *fakeBackend) setApplyError(err error, partial *AppliedState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.applyErr = err
	b.applyPartial = cloneApplied(partial)
}

func (b *fakeBackend) setRestoreConflicts(conflicts []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.restoreConflicts = append([]string(nil), conflicts...)
}

func (b *fakeBackend) lastApplied() *AppliedState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return cloneApplied(b.applied)
}

func (b *fakeBackend) lastPrevious() *AppliedState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return cloneApplied(b.lastPrev)
}

func (b *fakeBackend) lastRestoreApplied() *AppliedState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return cloneApplied(b.lastRestoreActual)
}

type checkingBackend struct {
	*fakeBackend
	mu        sync.Mutex
	conflicts []string
	checkErr  error
}

func (b *checkingBackend) Check(context.Context, *model.Normalized, *AppliedState) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.conflicts...), b.checkErr
}

func (b *checkingBackend) setCheckConflicts(conflicts []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.conflicts = append([]string(nil), conflicts...)
}

func startTestServer(t *testing.T, backend Backend, cfg Config) (*Server, string) {
	t.Helper()
	srv, err := NewServer(cfg, backend)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		srv.Shutdown()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("server did not stop")
		}
	})
	return srv, ln.Addr().String()
}

type testClient struct {
	t      *testing.T
	conn   net.Conn
	reader *rpc.Reader
	writer *rpc.Writer
	nextID uint64
}

func dialTestServer(t *testing.T, addr string) *testClient {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c := &testClient{t: t, conn: conn, reader: rpc.NewReader(conn), writer: rpc.NewWriter(conn)}
	t.Cleanup(c.close)
	return c
}

func (c *testClient) close() {
	_ = c.conn.Close()
}

func (c *testClient) hello(t *testing.T, token string) helloResult {
	t.Helper()
	raw, rpcErr := c.call(t, "hello", map[string]any{
		"protocol_version": model.ProtocolVersion,
		"app_version":      "test-app",
		"token":            token,
	})
	if rpcErr != nil {
		t.Fatalf("hello: %s: %s", rpcErr.Code, rpcErr.Message)
	}
	return decodeResult[helloResult](t, raw)
}

func (c *testClient) callOK(t *testing.T, method string, params any) json.RawMessage {
	t.Helper()
	raw, rpcErr := c.call(t, method, params)
	if rpcErr != nil {
		t.Fatalf("%s: %s: %s", method, rpcErr.Code, rpcErr.Message)
	}
	return raw
}

func (c *testClient) call(t *testing.T, method string, params any) (json.RawMessage, *rpc.Error) {
	t.Helper()
	c.nextID++
	id := c.nextID
	_ = c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.writer.WriteRequest(id, method, params); err != nil {
		t.Fatalf("write %s: %v", method, err)
	}
	for {
		msg, err := c.reader.Read()
		if err != nil {
			t.Fatalf("read %s: %v", method, err)
		}
		if msg.Kind == rpc.KindEvent {
			continue
		}
		if msg.Kind != rpc.KindResponse || msg.ID != id {
			t.Fatalf("unexpected response: %+v", msg)
		}
		return msg.Result, msg.Error
	}
}

func decodeResult[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	return v
}

func decodeStatus(t *testing.T, raw json.RawMessage) *Status {
	t.Helper()
	return decodeResult[*Status](t, raw)
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}
