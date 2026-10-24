package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
)

const (
	helperProtocolVersion = "1"
	heartbeatTimeout      = 20 * time.Second
	reconcileInterval     = 15 * time.Second
	opTimeout             = 60 * time.Second
)

var restoreGrace = 3 * time.Second

const (
	statusDisabled = "disabled"
	statusActive   = "active"
	statusApplying = "applying"
	statusConflict = "conflict"
)

type serverConfig struct {
	stateDir  string
	version   string
	platform  string
	tokenHash []byte
	tokenDir  string
}

type Server struct {
	cfg     serverConfig
	backend Backend
	store   *journalStore
	log     *slog.Logger

	opMu    sync.Mutex
	journal *Journal

	mu             sync.Mutex
	conns          map[net.Conn]struct{}
	sessionConn    net.Conn
	sessionUID     int
	sessionWriter  *rpc.Writer
	pendingRestore *time.Timer
}

func NewServer(cfg serverConfig, backend Backend, log *slog.Logger) (*Server, error) {
	if backend == nil || log == nil {
		return nil, errors.New("helper: backend and logger are required")
	}
	if cfg.stateDir == "" {
		return nil, errors.New("helper: state directory is required")
	}
	store := newJournalStore(cfg.stateDir)
	j, err := store.Load()
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:     cfg,
		backend: backend,
		store:   store,
		log:     log,
		journal: j,
		conns:   make(map[net.Conn]struct{}),
	}, nil
}

// Recover 在开始服务前恢复上次崩溃遗留的系统代理。
func (s *Server) Recover(ctx context.Context) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.journal == nil {
		return nil
	}
	s.log.Warn("recovering system proxy journal from previous run", "state", s.journal.State)
	_, err := s.restoreLocked(ctx)
	return err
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

// Shutdown 关闭现有客户端连接并在退出前恢复系统代理。
func (s *Server) Shutdown() {
	s.closeConns()
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.journal == nil {
		return
	}
	if _, err := s.restoreLocked(ctx); err != nil {
		s.log.Error("restore system proxy on shutdown failed", "err", err)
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
	heartbeat := time.AfterFunc(heartbeatTimeout, func() { _ = conn.Close() })
	defer heartbeat.Stop()

	authed := false
	for {
		msg, err := reader.Read()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrClosed) {
				s.log.Debug("helper client disconnected", "err", err)
			}
			return
		}
		heartbeat.Reset(heartbeatTimeout)
		if msg.Kind != rpc.KindRequest {
			_ = writer.WriteError(msg.ID, "invalid_message", "expected request")
			continue
		}
		if !authed {
			if msg.Method != "hello" {
				_ = writer.WriteError(msg.ID, "not_ready", "hello must be the first request")
				continue
			}
			uid, rerr := s.handleHello(ctx, conn, msg.Params)
			if rerr != nil {
				_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
				return
			}
			authed = true
			if err := writer.WriteResponse(msg.ID, map[string]any{
				"protocol_version": helperProtocolVersion,
				"version":          s.cfg.version,
				"platform":         s.cfg.platform,
				"uid":              uid,
			}); err != nil {
				return
			}
			s.setSessionWriter(conn, writer)
			continue
		}
		result, rerr := s.dispatch(ctx, msg.Method, msg.Params)
		if rerr != nil {
			_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
			continue
		}
		_ = writer.WriteResponse(msg.ID, result)
	}
}

func (s *Server) handleHello(ctx context.Context, conn net.Conn, raw json.RawMessage) (int, *rpc.Error) {
	var p struct {
		ProtocolVersion string `json:"protocol_version"`
		AppVersion      string `json:"app_version"`
		Token           string `json:"token"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return 0, &rpc.Error{Code: "invalid_params", Message: err.Error()}
	}
	if p.ProtocolVersion != helperProtocolVersion {
		return 0, &rpc.Error{Code: "version_mismatch",
			Message: fmt.Sprintf("helper protocol %s, client sent %s", helperProtocolVersion, p.ProtocolVersion)}
	}
	uid, err := s.authenticate(conn, p.Token)
	if err != nil {
		return 0, &rpc.Error{Code: "unauthorized", Message: err.Error()}
	}
	if !s.claimSession(conn, uid) {
		return 0, &rpc.Error{Code: "busy", Message: "another tporter session is using the helper"}
	}
	s.log.Info("helper client connected", "app_version", p.AppVersion, "uid", uid)
	return uid, nil
}

func (s *Server) authenticate(conn net.Conn, token string) (int, error) {
	if s.cfg.tokenDir != "" {
		uid, ok := peerUID(conn)
		if !ok {
			return 0, errors.New("cannot determine client uid")
		}
		raw, err := os.ReadFile(filepath.Join(s.cfg.tokenDir, fmt.Sprintf("%d", uid)))
		if err != nil {
			return 0, errors.New("no helper authorization for this user")
		}
		want, err := decodeTokenFile(raw)
		if err != nil {
			return 0, errors.New("invalid helper authorization file")
		}
		if !validToken(token, want) {
			return 0, errors.New("invalid helper token")
		}
		return int(uid), nil
	}
	if len(s.cfg.tokenHash) > 0 && !validToken(token, s.cfg.tokenHash) {
		return 0, errors.New("invalid helper token")
	}
	return 0, nil
}

func validToken(token string, want []byte) bool {
	if token == "" || len(want) == 0 {
		return false
	}
	got := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], want) == 1
}

// decodeTokenFile 读取安装器写入的 sha256(token) 十六进制摘要。
// 安装器可能以文本方式写入并带结尾换行，解析时必须容忍空白。
func decodeTokenFile(raw []byte) ([]byte, error) {
	return hex.DecodeString(strings.TrimSpace(string(raw)))
}

func (s *Server) claimSession(conn net.Conn, uid int) bool {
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
	s.sessionUID = uid
	return true
}

func (s *Server) releaseSession(conn net.Conn) {
	s.mu.Lock()
	if s.sessionConn != conn {
		s.mu.Unlock()
		return
	}
	s.sessionConn = nil
	s.sessionUID = 0
	s.sessionWriter = nil
	if s.pendingRestore != nil {
		s.pendingRestore.Stop()
	}
	s.pendingRestore = time.AfterFunc(restoreGrace, func() {
		ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if s.journal == nil {
			return
		}
		s.log.Warn("client disconnected; restoring system proxy")
		if _, err := s.restoreLocked(ctx); err != nil {
			s.log.Error("automatic system proxy restore failed", "err", err)
		}
	})
	s.mu.Unlock()
}

func (s *Server) sessionActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionConn != nil
}

func (s *Server) setSessionWriter(conn net.Conn, writer *rpc.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionConn == conn {
		s.sessionWriter = writer
	}
}

// emitSessionEvent 向当前客户端发送事件；没有会话时丢弃，由 controller 在重连后自行对账。
func (s *Server) emitSessionEvent(event string) {
	s.mu.Lock()
	writer := s.sessionWriter
	s.mu.Unlock()
	if writer == nil {
		return
	}
	if err := writer.WriteEvent(event, nil); err != nil {
		s.log.Debug("send helper event failed", "event", event, "err", err)
	}
}

func (s *Server) dispatch(ctx context.Context, method string, raw json.RawMessage) (any, *rpc.Error) {
	switch method {
	case "apply":
		var p struct {
			Target Target `json:"target"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}
		}
		st, err := s.apply(ctx, p.Target)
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
	case "status":
		return s.status(ctx), nil
	case "heartbeat":
		return s.status(ctx), nil
	default:
		return nil, &rpc.Error{Code: "unknown_method", Message: "unknown method " + method}
	}
}

func (s *Server) apply(ctx context.Context, target Target) (*helperStatus, error) {
	if _, err := target.ports(); err != nil {
		return nil, &serviceError{code: "invalid_params", err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.journal != nil {
		if s.journal.State == journalActive && s.journal.Target == target {
			return s.statusLocked(), nil
		}
		return nil, &serviceError{
			code: "already_active",
			err:  errors.New("helper already has an active or conflicting proxy state; restore it first"),
		}
	}
	s.mu.Lock()
	uid := s.sessionUID
	s.mu.Unlock()
	if err := s.backend.Preflight(ctx); err != nil {
		return nil, &serviceError{code: "unsupported", err: err}
	}
	snapshot, err := s.backend.Capture(ctx)
	if err != nil {
		return nil, &serviceError{code: "capture_failed", err: err}
	}
	j := &Journal{
		Version:   journalVersion,
		State:     journalApplying,
		Target:    target,
		Snapshot:  snapshot,
		OwnerUID:  uid,
		UpdatedAt: time.Now().UnixMilli(),
	}
	if err := s.store.Save(j); err != nil {
		return nil, &serviceError{code: "state_failed", err: err}
	}
	s.journal = j
	if err := s.backend.Apply(ctx, target, snapshot); err != nil {
		s.log.Error("apply system proxy failed; rolling back", "err", err)
		report, rerr := s.backend.Restore(ctx, target, snapshot)
		if rerr != nil || len(report.Conflicts) > 0 {
			j.State = journalConflict
			j.Message = fmt.Sprintf("apply failed: %v; rollback issues: %v %v", err, rerr, report.Conflicts)
			j.Conflicts = report.Conflicts
			_ = s.store.Save(j)
		} else {
			_ = s.store.Clear()
			s.journal = nil
		}
		return nil, &serviceError{code: "apply_failed", err: err}
	}
	j.State = journalActive
	j.UpdatedAt = time.Now().UnixMilli()
	if err := s.store.Save(j); err != nil {
		// 系统代理已经生效，journal 更新失败时尽量回滚，避免无法恢复。
		report, _ := s.backend.Restore(ctx, target, snapshot)
		if len(report.Conflicts) == 0 {
			_ = s.store.Clear()
			s.journal = nil
		}
		return nil, &serviceError{code: "state_failed", err: err}
	}
	s.log.Info("system proxy enabled", "http", target.HTTPAddr, "socks", target.SOCKSAddr)
	return s.statusLocked(), nil
}

func (s *Server) restore(ctx context.Context) (*helperStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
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
		st.State = statusConflict
		st.Conflicts = append([]string(nil), conflicts...)
		st.Message = "some proxy settings were changed by another program; left untouched"
	}
	return st, nil
}

// restoreLocked 尽力恢复所有仍属于 tporter 的字段；被外部程序改过的字段保持原样。
// 存在冲突时清理 journal：本次已恢复其余字段，继续保留只会让后续每次恢复都重复
// 同一个冲突并永久无法再次开启。冲突通过返回值一次性交给调用方展示。
func (s *Server) restoreLocked(ctx context.Context) ([]string, error) {
	j := s.journal
	if j == nil {
		return nil, nil
	}
	report, err := s.backend.Restore(ctx, j.Target, j.Snapshot)
	if err != nil {
		j.State = journalConflict
		j.Message = err.Error()
		j.UpdatedAt = time.Now().UnixMilli()
		_ = s.store.Save(j)
		return nil, &serviceError{code: "restore_failed", err: err}
	}
	if len(report.Conflicts) > 0 {
		if err := s.store.Clear(); err != nil {
			return nil, &serviceError{code: "state_failed", err: err}
		}
		s.journal = nil
		s.log.Warn("system proxy restore conflict", "conflicts", report.Conflicts)
		return report.Conflicts, nil
	}
	if err := s.store.Clear(); err != nil {
		return nil, &serviceError{code: "state_failed", err: err}
	}
	s.journal = nil
	s.log.Info("system proxy restored")
	return nil, nil
}

func (s *Server) status(ctx context.Context) *helperStatus {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.statusLocked()
}

func (s *Server) statusLocked() *helperStatus {
	st := &helperStatus{
		Version:         s.cfg.version,
		ProtocolVersion: helperProtocolVersion,
		Platform:        s.cfg.platform,
		State:           statusDisabled,
	}
	if s.journal != nil {
		st.State = s.journal.State
		target := s.journal.Target
		st.Target = &target
		st.Message = s.journal.Message
		st.Conflicts = append([]string(nil), s.journal.Conflicts...)
	}
	return st
}

func (s *Server) reconcileLoop(ctx context.Context) {
	reconciler, ok := s.backend.(Reconciler)
	if !ok {
		return
	}
	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.sessionActive() {
				continue
			}
			rctx, cancel := context.WithTimeout(ctx, opTimeout)
			err := s.reconcileOnce(rctx, reconciler)
			cancel()
			if err != nil {
				s.log.Warn("system proxy reconcile failed", "err", err)
			}
		}
	}
}

func (s *Server) reconcileOnce(ctx context.Context, reconciler Reconciler) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.journal == nil || s.journal.State != journalActive {
		return nil
	}
	updated, added, err := reconciler.Reconcile(ctx, s.journal.Target, s.journal.Snapshot)
	if err != nil || len(added) == 0 {
		return err
	}
	j := s.journal
	oldSnapshot := j.Snapshot
	j.Snapshot = updated
	j.State = journalApplying
	j.UpdatedAt = time.Now().UnixMilli()
	if err := s.store.Save(j); err != nil {
		j.Snapshot = oldSnapshot
		j.State = journalActive
		return err
	}
	if err := reconciler.ApplyAdded(ctx, j.Target, updated, added); err != nil {
		j.State = journalActive
		j.Message = "new network service could not be configured: " + err.Error()
		_ = s.store.Save(j)
		return err
	}
	j.State = journalActive
	j.Message = ""
	j.UpdatedAt = time.Now().UnixMilli()
	return s.store.Save(j)
}

type helperStatus struct {
	Version         string   `json:"version"`
	ProtocolVersion string   `json:"protocol_version"`
	Platform        string   `json:"platform"`
	State           string   `json:"state"`
	Target          *Target  `json:"target,omitempty"`
	Message         string   `json:"message,omitempty"`
	Conflicts       []string `json:"conflicts,omitempty"`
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
	return "internal"
}
