package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

const (
	statusDisabled = "disabled"

	defaultHeartbeatTimeout  = 20 * time.Second
	defaultRestoreGrace      = 3 * time.Second
	defaultOperationTimeout  = 60 * time.Second
	defaultReconcileInterval = 15 * time.Second
)

type Server struct {
	cfg     Config
	backend Backend
	store   *journalStore
	log     *slog.Logger

	opMu    sync.Mutex
	journal *Journal

	mu             sync.Mutex
	conns          map[net.Conn]struct{}
	sessionConn    net.Conn
	sessionPeer    string
	sessionWriter  *rpc.Writer
	pendingRestore *time.Timer
}

func NewServer(cfg Config, backend Backend) (*Server, error) {
	if backend == nil {
		return nil, errors.New("control: backend is required")
	}
	if cfg.StateDir == "" {
		return nil, errors.New("control: state directory is required")
	}
	if err := cfg.Auth.validate(); err != nil {
		return nil, err
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.Platform == "" {
		cfg.Platform = runtime.GOOS
	}
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = defaultHeartbeatTimeout
	}
	if cfg.RestoreGrace <= 0 {
		cfg.RestoreGrace = defaultRestoreGrace
	}
	if cfg.OperationTimeout <= 0 {
		cfg.OperationTimeout = defaultOperationTimeout
	}
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = defaultReconcileInterval
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create net-helper state directory: %w", err)
	}
	store := newJournalStore(cfg.StateDir)
	journal, err := store.Load()
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:     cfg,
		backend: backend,
		store:   store,
		log:     cfg.Logger,
		journal: journal,
		conns:   make(map[net.Conn]struct{}),
	}, nil
}

// Recover restores state left by a previous helper process before the server
// accepts clients. Conflicts are preserved in the journal and reported through
// status rather than silently discarded.
func (s *Server) Recover(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.journal == nil {
		return nil
	}
	s.log.Warn("recovering net-helper journal from previous run", "state", s.journal.State)
	conflicts, err := s.restoreLocked(ctx)
	if err != nil {
		return err
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("net-helper recovery conflicts: %v", conflicts)
	}
	return nil
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		s.closeConns()
	}()
	go s.reconcileLoop(ctx)

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.trackConn(conn, true)
		go s.handleConn(ctx, conn)
	}
}

// Shutdown closes client connections and restores routes and DNS. A restore
// conflict leaves the journal in place for the next start or an explicit retry.
func (s *Server) Shutdown() {
	s.closeConns()
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.OperationTimeout)
	defer cancel()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.journal == nil {
		return
	}
	if _, err := s.restoreLocked(ctx); err != nil {
		s.log.Error("restore TUN network state on shutdown failed", "err", err)
	}
}

func (s *Server) closeConns() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (s *Server) trackConn(conn net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[conn] = struct{}{}
	} else {
		delete(s.conns, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer func() {
		s.trackConn(conn, false)
		s.releaseSession(conn)
		_ = conn.Close()
	}()
	reader := rpc.NewReader(conn)
	writer := rpc.NewWriter(conn)
	heartbeat := time.AfterFunc(s.cfg.HeartbeatTimeout, func() { _ = conn.Close() })
	defer heartbeat.Stop()

	authed := false
	for {
		msg, err := reader.Read()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrClosed) {
				s.log.Debug("net-helper client disconnected", "err", err)
			}
			return
		}
		heartbeat.Reset(s.cfg.HeartbeatTimeout)
		if msg.Kind != rpc.KindRequest {
			_ = writer.WriteError(msg.ID, "invalid_message", "expected request")
			continue
		}

		// Long applies must not lose the session just because the client cannot
		// send heartbeats while its request is in flight.
		heartbeat.Stop()
		if !authed {
			if msg.Method != "hello" {
				_ = writer.WriteError(msg.ID, "not_ready", "hello must be the first request")
				heartbeat.Reset(s.cfg.HeartbeatTimeout)
				continue
			}
			peer, rerr := s.handleHello(conn, msg.Params)
			if rerr != nil {
				_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
				return
			}
			if err := writer.WriteResponse(msg.ID, s.helloResult(peer)); err != nil {
				return
			}
			s.setSessionWriter(conn, writer)
			authed = true
			heartbeat.Reset(s.cfg.HeartbeatTimeout)
			continue
		}

		if msg.Method == "hello" {
			_ = writer.WriteError(msg.ID, "invalid_state", "hello already completed")
			heartbeat.Reset(s.cfg.HeartbeatTimeout)
			continue
		}
		result, rerr := s.dispatch(ctx, msg.Method, msg.Params)
		if rerr != nil {
			_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
		} else if err := writer.WriteResponse(msg.ID, result); err != nil {
			return
		}
		heartbeat.Reset(s.cfg.HeartbeatTimeout)
	}
}

func (s *Server) handleHello(conn net.Conn, raw json.RawMessage) (string, *rpc.Error) {
	var p struct {
		ProtocolVersion string `json:"protocol_version"`
		AppVersion      string `json:"app_version"`
		Token           string `json:"token"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", &rpc.Error{Code: "invalid_params", Message: err.Error()}
	}
	if p.ProtocolVersion != model.ProtocolVersion {
		return "", &rpc.Error{
			Code:    "protocol_mismatch",
			Message: fmt.Sprintf("helper protocol %s, client sent %s", model.ProtocolVersion, p.ProtocolVersion),
		}
	}
	peer, err := s.cfg.Auth.authenticate(conn, p.Token)
	if err != nil {
		return "", &rpc.Error{Code: "unauthorized", Message: err.Error()}
	}
	if !s.claimSession(conn, peer) {
		return "", &rpc.Error{Code: "busy", Message: "another tporter session is using the TUN helper"}
	}
	s.log.Info("net-helper client connected", "app_version", p.AppVersion, "peer", peer)
	return peer, nil
}

type helloResult struct {
	ProtocolVersion string `json:"protocol_version"`
	Version         string `json:"version"`
	Platform        string `json:"platform"`
	Peer            string `json:"peer,omitempty"`
	FakeIPCIDR      string `json:"fake_ip_cidr"`
	TunAddress      string `json:"tun_address"`
	DNSAddr         string `json:"dns_addr"`
	MTU             int    `json:"mtu"`
}

func (s *Server) helloResult(peer string) helloResult {
	return helloResult{
		ProtocolVersion: model.ProtocolVersion,
		Version:         s.cfg.Version,
		Platform:        s.cfg.Platform,
		Peer:            peer,
		FakeIPCIDR:      model.FakeIPCIDR,
		TunAddress:      model.TUNAddress,
		DNSAddr:         net.JoinHostPort(model.DNSAddress, "53"),
		MTU:             model.MTU,
	}
}

func (s *Server) claimSession(conn net.Conn, peer string) bool {
	// Serialize with lease-triggered restore so a reconnecting client cannot
	// race a restore that has already fired.
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionConn != nil {
		return false
	}
	if s.pendingRestore != nil {
		s.pendingRestore.Stop()
		s.pendingRestore = nil
	}
	s.sessionConn = conn
	s.sessionPeer = peer
	return true
}

func (s *Server) releaseSession(conn net.Conn) {
	s.mu.Lock()
	if s.sessionConn != conn {
		s.mu.Unlock()
		return
	}
	s.sessionConn = nil
	s.sessionPeer = ""
	s.sessionWriter = nil
	if s.pendingRestore != nil {
		s.pendingRestore.Stop()
	}
	grace := s.cfg.RestoreGrace
	s.pendingRestore = time.AfterFunc(grace, func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.OperationTimeout)
		defer cancel()
		s.opMu.Lock()
		defer s.opMu.Unlock()
		s.mu.Lock()
		active := s.sessionConn != nil
		s.mu.Unlock()
		if active || s.journal == nil {
			return
		}
		if s.journal.State != stateActive && s.journal.State != stateApplying {
			return
		}
		s.log.Warn("net-helper client disconnected; restoring TUN network state")
		if _, err := s.restoreLocked(ctx); err != nil {
			s.log.Error("automatic TUN restore failed", "err", err)
		}
	})
	s.mu.Unlock()
}

func (s *Server) sessionActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionConn != nil
}

func (s *Server) currentPeer() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionPeer
}

func (s *Server) setSessionWriter(conn net.Conn, writer *rpc.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionConn == conn {
		s.sessionWriter = writer
	}
}

// emitSessionEvent drops events when no client is connected; the controller
// reconciles through status after reconnecting.
func (s *Server) emitSessionEvent(event string, data any) {
	s.mu.Lock()
	writer := s.sessionWriter
	s.mu.Unlock()
	if writer == nil {
		return
	}
	if err := writer.WriteEvent(event, data); err != nil {
		s.log.Debug("send net-helper event failed", "event", event, "err", err)
	}
}

func (s *Server) dispatch(ctx context.Context, method string, raw json.RawMessage) (any, *rpc.Error) {
	switch method {
	case "apply":
		cfg, err := decodeConfig(raw)
		if err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}
		}
		st, err := s.apply(ctx, cfg)
		if err != nil {
			return nil, &rpc.Error{Code: errorCode(err), Message: err.Error()}
		}
		return st, nil
	case "restore":
		st, err := s.restore(ctx)
		if err != nil {
			return nil, &rpc.Error{Code: errorCode(err), Message: err.Error()}
		}
		return st, nil
	case "status", "heartbeat":
		return s.status(), nil
	default:
		return nil, &rpc.Error{Code: "unknown_method", Message: "unknown method " + method}
	}
}

func decodeConfig(raw json.RawMessage) (model.Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg model.Config
	if err := dec.Decode(&cfg); err != nil {
		return model.Config{}, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return model.Config{}, errors.New("unexpected data after apply config")
	}
	return cfg, nil
}

func (s *Server) apply(ctx context.Context, raw model.Config) (*Status, error) {
	norm, err := model.ParseConfig(raw)
	if err != nil {
		return nil, &serviceError{code: model.ErrorCode(err), err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	s.opMu.Lock()
	defer s.opMu.Unlock()

	if s.journal != nil {
		switch s.journal.State {
		case stateActive:
			if configsEqual(s.journal.Config, norm.Config) {
				return s.statusLocked(), nil
			}
			return s.updateLocked(ctx, norm)
		case stateApplying, stateConflict:
			return nil, &serviceError{
				code: "restore_required",
				err:  errors.New("net-helper still has an applied or conflicting state; restore it first"),
			}
		default:
			return nil, &serviceError{code: "state_failed", err: fmt.Errorf("invalid journal state %q", s.journal.State)}
		}
	}
	return s.freshApplyLocked(ctx, norm)
}

func (s *Server) freshApplyLocked(ctx context.Context, norm *model.Normalized) (*Status, error) {
	if err := s.backend.Preflight(ctx); err != nil {
		return nil, &serviceError{code: "unsupported", err: err}
	}
	snapshot, err := s.backend.Snapshot(ctx, norm)
	if err != nil {
		return nil, &serviceError{code: "snapshot_failed", err: err}
	}
	if len(snapshot) == 0 || !json.Valid(snapshot) {
		return nil, &serviceError{code: "snapshot_failed", err: errors.New("backend returned an invalid snapshot")}
	}
	j := &Journal{
		Version:   journalVersion,
		State:     stateApplying,
		Config:    cloneConfig(norm.Config),
		Snapshot:  append(json.RawMessage(nil), snapshot...),
		Owner:     s.currentPeer(),
		UpdatedAt: time.Now().UnixMilli(),
	}
	if err := s.store.Save(j); err != nil {
		return nil, &serviceError{code: "state_failed", err: err}
	}
	s.journal = j

	applied, err := s.backend.Apply(ctx, norm, nil)
	if err != nil {
		s.log.Error("apply TUN network state failed; rolling back", "err", err)
		s.abortApplyLocked(j, applied, err)
		return nil, &serviceError{code: model.ErrorCode(err), err: err}
	}
	if applied == nil {
		err := errors.New("backend returned no applied state")
		s.abortApplyLocked(j, nil, err)
		return nil, &serviceError{code: "apply_failed", err: err}
	}
	j.Applied = cloneApplied(applied)
	j.State = stateActive
	j.Message = ""
	j.Conflicts = nil
	j.UpdatedAt = time.Now().UnixMilli()
	if err := s.store.Save(j); err != nil {
		s.log.Error("persist active TUN journal failed; tearing down", "err", err)
		s.abortApplyLocked(j, applied, fmt.Errorf("persist active journal: %w", err))
		return nil, &serviceError{code: "state_failed", err: err}
	}
	s.log.Info("TUN capture enabled", "interface", applied.Interface, "routes", len(applied.Routes), "dns", applied.DNS)
	return s.statusLocked(), nil
}

func (s *Server) updateLocked(ctx context.Context, norm *model.Normalized) (*Status, error) {
	j := s.journal
	previous := cloneJournal(j)
	j.Config = cloneConfig(norm.Config)
	j.State = stateApplying
	j.Owner = s.currentPeer()
	j.Message = ""
	j.Conflicts = nil
	j.UpdatedAt = time.Now().UnixMilli()
	if err := s.store.Save(j); err != nil {
		*j = *previous
		return nil, &serviceError{code: "state_failed", err: err}
	}

	applied, err := s.backend.Apply(ctx, norm, cloneApplied(previous.Applied))
	if err != nil {
		s.log.Error("update TUN network state failed", "err", err)
		if applied != nil {
			j.Config = cloneConfig(norm.Config)
			j.Applied = cloneApplied(applied)
			j.State = stateConflict
			j.Message = fmt.Sprintf("TUN update failed with partial changes: %v", err)
			j.UpdatedAt = time.Now().UnixMilli()
			if serr := s.store.Save(j); serr != nil {
				s.log.Error("persist TUN update conflict failed", "err", serr)
			}
		} else {
			*j = *previous
			if serr := s.store.Save(j); serr != nil {
				s.log.Error("restore TUN journal after failed update failed", "err", serr)
				j.State = stateConflict
				j.Message = "failed to restore journal after a failed update: " + serr.Error()
				return nil, &serviceError{code: "state_failed", err: serr}
			}
		}
		return nil, &serviceError{code: model.ErrorCode(err), err: err}
	}
	if applied == nil {
		err := errors.New("backend returned no applied state")
		*j = *previous
		_ = s.store.Save(j)
		return nil, &serviceError{code: "apply_failed", err: err}
	}
	j.Applied = cloneApplied(applied)
	j.State = stateActive
	j.Message = ""
	j.Conflicts = nil
	j.UpdatedAt = time.Now().UnixMilli()
	if err := s.store.Save(j); err != nil {
		s.log.Error("persist updated TUN journal failed; tearing down", "err", err)
		s.abortApplyLocked(j, applied, fmt.Errorf("persist updated journal: %w", err))
		return nil, &serviceError{code: "state_failed", err: err}
	}
	s.log.Info("TUN capture updated", "interface", applied.Interface, "routes", len(applied.Routes))
	return s.statusLocked(), nil
}

// abortApplyLocked is called after a failed or unjournaled fresh apply. It
// removes any partial state and leaves the journal intact only when rollback is
// incomplete, so conflicts are never reported as clean.
func (s *Server) abortApplyLocked(j *Journal, partial *AppliedState, cause error) {
	if partial == nil {
		if err := s.store.Clear(); err != nil {
			s.log.Error("clear journal after failed apply", "err", err)
			j.State = stateConflict
			j.Message = fmt.Sprintf("apply failed: %v; clear journal failed: %v", cause, err)
			j.UpdatedAt = time.Now().UnixMilli()
			_ = s.store.Save(j)
			s.journal = j
			return
		}
		s.journal = nil
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.OperationTimeout)
	defer cancel()
	report, err := s.backend.Restore(ctx, j.Config, j.Snapshot, cloneApplied(partial))
	if err == nil && len(report.Conflicts) == 0 {
		if cerr := s.store.Clear(); cerr != nil {
			s.log.Error("clear journal after rollback", "err", cerr)
			j.State = stateConflict
			j.Applied = cloneApplied(partial)
			j.Message = fmt.Sprintf("apply failed: %v; state removed but journal could not be cleared: %v", cause, cerr)
			j.UpdatedAt = time.Now().UnixMilli()
			_ = s.store.Save(j)
			s.journal = j
			return
		}
		s.journal = nil
		return
	}
	j.State = stateConflict
	j.Applied = cloneApplied(partial)
	j.Message = fmt.Sprintf("apply failed: %v; rollback incomplete: %v", cause, err)
	j.Conflicts = append([]string(nil), report.Conflicts...)
	j.UpdatedAt = time.Now().UnixMilli()
	if serr := s.store.Save(j); serr != nil {
		s.log.Error("persist rollback conflict failed", "err", serr)
	}
	s.journal = j
}

func (s *Server) restore(ctx context.Context) (*Status, error) {
	ctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
	defer cancel()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.journal == nil {
		return s.statusLocked(), nil
	}
	conflicts, err := s.restoreLocked(ctx)
	if err != nil {
		return nil, err
	}
	st := s.statusLocked()
	if len(conflicts) > 0 {
		st.State = stateConflict
		st.Conflicts = append([]string(nil), conflicts...)
		if st.Message == "" {
			st.Message = "some network settings were changed by another program; left untouched"
		}
	}
	return st, nil
}

// restoreLocked removes only values the helper still owns. External changes are
// reported and the journal is kept so the conflict is not silently forgotten.
func (s *Server) restoreLocked(ctx context.Context) ([]string, error) {
	j := s.journal
	if j == nil {
		return nil, nil
	}
	report, err := s.backend.Restore(ctx, j.Config, j.Snapshot, cloneApplied(j.Applied))
	if err != nil {
		j.State = stateConflict
		j.Message = "restore failed: " + err.Error()
		j.UpdatedAt = time.Now().UnixMilli()
		if serr := s.store.Save(j); serr != nil {
			s.log.Error("persist restore failure failed", "err", serr)
		}
		s.log.Error("restore TUN network state failed", "err", err)
		return nil, &serviceError{code: "restore_failed", err: err}
	}
	if len(report.Conflicts) > 0 {
		j.State = stateConflict
		j.Conflicts = append([]string(nil), report.Conflicts...)
		j.Message = "some network settings were changed by another program; left untouched"
		j.UpdatedAt = time.Now().UnixMilli()
		if serr := s.store.Save(j); serr != nil {
			s.log.Error("persist restore conflict failed", "err", serr)
			return nil, &serviceError{code: "state_failed", err: serr}
		}
		s.log.Warn("TUN restore conflict", "conflicts", report.Conflicts)
		return report.Conflicts, nil
	}
	if err := s.store.Clear(); err != nil {
		j.State = stateConflict
		j.Message = "network state restored but the journal could not be cleared: " + err.Error()
		j.UpdatedAt = time.Now().UnixMilli()
		_ = s.store.Save(j)
		return nil, &serviceError{code: "state_failed", err: err}
	}
	s.journal = nil
	s.log.Info("TUN network state restored")
	return nil, nil
}

func (s *Server) status() *Status {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.statusLocked()
}

func (s *Server) statusLocked() *Status {
	st := &Status{
		Version:         s.cfg.Version,
		ProtocolVersion: model.ProtocolVersion,
		Platform:        s.cfg.Platform,
		State:           statusDisabled,
		FakeIPCIDR:      model.FakeIPCIDR,
		TunAddress:      model.TUNAddress,
		DNSAddr:         net.JoinHostPort(model.DNSAddress, "53"),
		MTU:             model.MTU,
	}
	j := s.journal
	if j == nil {
		return st
	}
	st.State = j.State
	cfg := cloneConfig(j.Config)
	st.Config = &cfg
	st.Message = j.Message
	st.Conflicts = append([]string(nil), j.Conflicts...)
	if j.Applied != nil {
		st.Interface = j.Applied.Interface
		st.Routes = append([]string(nil), j.Applied.Routes...)
		st.DNS = append([]string(nil), j.Applied.DNS...)
		st.Warnings = append([]Warning(nil), j.Applied.Warnings...)
	}
	if provider, ok := s.backend.(StatsProvider); ok {
		if stats := provider.Stats(); stats != nil {
			if raw, err := json.Marshal(stats); err == nil {
				st.Stats = raw
			} else {
				s.log.Debug("marshal net-helper stats failed", "err", err)
			}
		}
	}
	return st
}

func (s *Server) reconcileLoop(ctx context.Context) {
	checker, ok := s.backend.(Checker)
	if !ok {
		return
	}
	ticker := time.NewTicker(s.cfg.ReconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.sessionActive() {
				continue
			}
			rctx, cancel := context.WithTimeout(ctx, s.cfg.OperationTimeout)
			changed, err := s.reconcileOnce(rctx, checker)
			cancel()
			if err != nil {
				s.log.Warn("TUN network reconcile failed", "err", err)
				continue
			}
			if changed {
				s.emitSessionEvent("state.changed", s.status())
			}
		}
	}
}

func (s *Server) reconcileOnce(ctx context.Context, checker Checker) (bool, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	j := s.journal
	if j == nil || j.State != stateActive {
		return false, nil
	}
	norm, err := model.ParseConfig(j.Config)
	if err != nil {
		return false, err
	}
	conflicts, err := checker.Check(ctx, norm, cloneApplied(j.Applied))
	if err != nil {
		return false, err
	}
	if len(conflicts) == 0 {
		return false, nil
	}
	j.State = stateConflict
	j.Conflicts = append([]string(nil), conflicts...)
	j.Message = "network settings were changed outside the helper"
	j.UpdatedAt = time.Now().UnixMilli()
	if err := s.store.Save(j); err != nil {
		return false, err
	}
	s.log.Warn("TUN network settings conflict", "conflicts", conflicts)
	return true, nil
}

type serviceError struct {
	code string
	err  error
}

func (e *serviceError) Error() string { return e.err.Error() }
func (e *serviceError) Unwrap() error { return e.err }

func errorCode(err error) string {
	var se *serviceError
	if errors.As(err, &se) {
		return se.code
	}
	var me *model.Error
	if errors.As(err, &me) {
		return me.Code
	}
	return "internal"
}

func configsEqual(a, b model.Config) bool {
	return a.SocksAddr == b.SocksAddr &&
		a.UDPEnabled == b.UDPEnabled &&
		a.DNSFallback == b.DNSFallback &&
		slices.Equal(a.EgressCIDRs, b.EgressCIDRs) &&
		slices.Equal(a.DNSSuffixes, b.DNSSuffixes)
}

func cloneConfig(cfg model.Config) model.Config {
	cfg.EgressCIDRs = append([]string(nil), cfg.EgressCIDRs...)
	cfg.DNSSuffixes = append([]string(nil), cfg.DNSSuffixes...)
	return cfg
}

func cloneApplied(a *AppliedState) *AppliedState {
	if a == nil {
		return nil
	}
	out := *a
	out.Routes = append([]string(nil), a.Routes...)
	out.DNS = append([]string(nil), a.DNS...)
	out.Warnings = append([]Warning(nil), a.Warnings...)
	out.Details = append(json.RawMessage(nil), a.Details...)
	return &out
}

func cloneJournal(j *Journal) *Journal {
	if j == nil {
		return nil
	}
	out := *j
	out.Config = cloneConfig(j.Config)
	out.Snapshot = append(json.RawMessage(nil), j.Snapshot...)
	out.Applied = cloneApplied(j.Applied)
	out.Conflicts = append([]string(nil), j.Conflicts...)
	return &out
}
