// Package helper implements the privileged net-helper control server: a
// token-authenticated local RPC owns exactly one overlay capture and exposes a
// separate authenticated packet conduit.
package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/netconduit"
)

type Config struct {
	StateDir    string
	ConduitPath string
	TokenHash   []byte
	// AllowedUID restricts local control and conduit clients. Nil disables the
	// peer-credential check for platform-neutral tests.
	AllowedUID *uint32
	Version    string
	Platform   string
	Logger     *slog.Logger
}

type Server struct {
	cfg    Config
	store  *journalStore
	log    *slog.Logger
	opMu   sync.Mutex
	mu     sync.Mutex
	active *activeCapture
}

func New(cfg Config) (*Server, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("net-helper: state directory is required")
	}
	if cfg.ConduitPath == "" {
		return nil, errors.New("net-helper: conduit path is required")
	}
	if err := validateSocketPath(cfg.ConduitPath); err != nil {
		return nil, fmt.Errorf("net-helper: conduit: %w", err)
	}
	if len(cfg.TokenHash) != sha256.Size {
		return nil, errors.New("net-helper: token hash must be 32 bytes")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.Platform == "" {
		cfg.Platform = "linux"
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("net-helper: create state directory: %w", err)
	}
	_ = os.Chmod(cfg.StateDir, 0o700)
	if err := prepareRuntimeDir(filepath.Dir(cfg.ConduitPath), cfg.AllowedUID); err != nil {
		return nil, fmt.Errorf("net-helper: prepare conduit directory: %w", err)
	}
	return &Server{cfg: cfg, store: newJournalStore(cfg.StateDir), log: cfg.Logger}, nil
}

// Recover removes resources left by a helper that exited without cleanup.
// Call it only after the control endpoint has been acquired.
func (s *Server) Recover(ctx context.Context) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	j, err := s.store.load()
	if err != nil {
		return err
	}
	if j == nil {
		return nil
	}
	s.log.Warn("recovering stale net-helper capture", "interface", j.Interface, "routes", j.Routes, "access_grant_routes", j.AccessGrantRoutes, "state", j.State)
	if err := cleanupOwned(j.Interface, j.VirtualIP, j.Routes, j.AccessGrantRoutes); err != nil {
		return err
	}
	removeSocketIfOwned(j.Conduit)
	if err := s.store.clear(); err != nil {
		return err
	}
	return nil
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if !s.uidAllowed(conn) {
			s.log.Warn("rejecting net-helper control connection from unauthorized user")
			_ = conn.Close()
			continue
		}
		go s.handleControl(ctx, conn)
	}
}

func (s *Server) Shutdown() {
	s.stopActive("shutdown")
}

func (s *Server) uidAllowed(conn net.Conn) bool {
	if s.cfg.AllowedUID == nil {
		return true
	}
	uid, ok := peerUID(conn)
	return ok && uid == *s.cfg.AllowedUID
}

func (s *Server) verifyToken(token string) bool {
	if token == "" {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], s.cfg.TokenHash) == 1
}

func (s *Server) handleControl(ctx context.Context, conn net.Conn) {
	defer func() {
		s.stopOwner(conn)
		_ = conn.Close()
	}()
	reader := rpc.NewReader(conn)
	writer := rpc.NewWriter(conn)
	authed := false
	protocol := ""
	for {
		msg, err := reader.Read()
		if err != nil {
			return
		}
		if msg.Kind != rpc.KindRequest {
			_ = writer.WriteError(msg.ID, "invalid_message", "expected request")
			continue
		}
		if !authed {
			if msg.Method != "hello" {
				_ = writer.WriteError(msg.ID, "not_ready", "hello must be the first request")
				continue
			}
			hello, rerr := s.handleHello(msg.Params)
			if rerr != nil {
				_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
				return
			}
			authed = true
			protocol = hello.ProtocolVersion
			if err := writer.WriteResponse(msg.ID, hello); err != nil {
				return
			}
			continue
		}
		result, rerr, shutdown := s.dispatch(ctx, conn, protocol, msg.Method, msg.Params)
		if rerr != nil {
			_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
		} else if err := writer.WriteResponse(msg.ID, result); err != nil {
			return
		}
		if shutdown {
			return
		}
	}
}

// capabilities lists additive protocol features supported by this helper. They
// are advertised for the only protocol this helper accepts (1.2).
func capabilities() []string {
	return []string{helperapi.CapabilityAccessGrantRoutesV1}
}

func (s *Server) handleHello(raw json.RawMessage) (helperapi.HelloResult, *rpc.Error) {
	var p helperapi.HelloParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return helperapi.HelloResult{}, &rpc.Error{Code: "invalid_params", Message: err.Error()}
		}
	}
	if p.ProtocolVersion != helperapi.ProtocolVersion {
		return helperapi.HelloResult{}, &rpc.Error{Code: "protocol_mismatch",
			Message: fmt.Sprintf("net-helper requires protocol %s; update net-helper or the app, client sent %q",
				helperapi.ProtocolVersion, p.ProtocolVersion)}
	}
	return helperapi.HelloResult{
		ProtocolVersion: helperapi.ProtocolVersion, Version: s.cfg.Version, Platform: s.cfg.Platform,
		Capabilities: capabilities(),
	}, nil
}

func (s *Server) dispatch(ctx context.Context, conn net.Conn, protocol, method string, raw json.RawMessage) (any, *rpc.Error, bool) {
	switch method {
	case "start":
		var req helperapi.StartRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}, false
		}
		if protocol != helperapi.ProtocolVersion {
			return nil, &rpc.Error{Code: "protocol_mismatch", Message: "start requires protocol " + helperapi.ProtocolVersion}, false
		}
		res, rerr := s.start(ctx, conn, req)
		return res, rerr, false
	case "update_access_grant_routes":
		if protocol != helperapi.ProtocolVersion {
			return nil, &rpc.Error{Code: "protocol_mismatch", Message: "update_access_grant_routes requires protocol " + helperapi.ProtocolVersion}, false
		}
		var req helperapi.UpdateAccessGrantRoutesParams
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}, false
		}
		res, rerr := s.updateAccessGrantRoutes(conn, req.AccessGrants)
		return res, rerr, false
	case "stop":
		s.stopActive("client request")
		return s.status(), nil, false
	case "status":
		return s.status(), nil, false
	case "shutdown":
		return s.status(), nil, true
	default:
		return nil, &rpc.Error{Code: "unknown_method", Message: "unknown method " + method}, false
	}
}

func (s *Server) start(ctx context.Context, conn net.Conn, req helperapi.StartRequest) (*helperapi.StartResult, *rpc.Error) {
	cfg, err := parseCaptureConfigAccessGrants(req.VirtualIP, req.Routes, req.TunName, req.MTU, req.AccessGrants)
	if err != nil {
		return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	busy := s.active != nil
	s.mu.Unlock()
	if busy {
		return nil, &rpc.Error{Code: "busy", Message: "a capture is already active"}
	}
	token, err := netconduit.NewToken(rand.Reader)
	if err != nil {
		return nil, &rpc.Error{Code: "internal", Message: err.Error()}
	}
	conduitPath := s.cfg.ConduitPath
	if err := os.MkdirAll(filepath.Dir(conduitPath), 0o700); err != nil {
		return nil, &rpc.Error{Code: "internal", Message: err.Error()}
	}
	if err := removeStaleSocket(conduitPath); err != nil {
		return nil, &rpc.Error{Code: "busy", Message: err.Error()}
	}
	j := &journal{
		State: "applying", Interface: cfg.TunName, VirtualIP: cfg.VIP.String(),
		Routes: cfg.routeStrings(), Conduit: conduitPath,
	}
	if err := s.store.save(j); err != nil {
		return nil, &rpc.Error{Code: "internal", Message: err.Error()}
	}
	capture, err := createCapture(cfg)
	if err != nil {
		// createCapture rolls back any interface it partially created. Never
		// call cleanupOwned here: the name may belong to a pre-existing TUN.
		_ = s.store.clear()
		return nil, &rpc.Error{Code: "start_failed", Message: err.Error()}
	}
	// The kernel may choose a different utunN name than requested; record the
	// actual interface before installing the routes' active journal state.
	j.Interface = capture.Name()
	if err := s.store.save(j); err != nil {
		_ = capture.Close()
		_ = s.store.clear()
		return nil, &rpc.Error{Code: "internal", Message: err.Error()}
	}
	accessGrantResults, err := applyAccessGrantPlans(capture, cfg.AccessGrants)
	if err != nil {
		_ = capture.Close()
		_ = s.store.clear()
		return nil, &rpc.Error{Code: "start_failed", Message: err.Error()}
	}
	j.AccessGrantRoutes = capture.AccessGrantRoutes()
	ln, err := net.Listen("unix", conduitPath)
	if err != nil {
		_ = capture.Close()
		_ = s.store.clear()
		return nil, &rpc.Error{Code: "internal", Message: fmt.Sprintf("listen conduit: %v", err)}
	}
	_ = os.Chmod(conduitPath, 0o600)
	if err := chownSocket(conduitPath, s.cfg.AllowedUID); err != nil {
		_ = ln.Close()
		_ = capture.Close()
		_ = os.Remove(conduitPath)
		_ = s.store.clear()
		return nil, &rpc.Error{Code: "internal", Message: err.Error()}
	}
	a := &activeCapture{
		srv: s, cfg: cfg, token: token, capture: capture, ln: ln,
		conduitPath: conduitPath, owner: conn, stop: make(chan struct{}),
	}
	a.setAccessGrantAccess(accessGrantResults)
	j.State = "active"
	if err := s.store.save(j); err != nil {
		_ = ln.Close()
		_ = capture.Close()
		_ = os.Remove(conduitPath)
		_ = s.store.clear()
		return nil, &rpc.Error{Code: "internal", Message: err.Error()}
	}
	s.mu.Lock()
	s.active = a
	s.mu.Unlock()
	a.run()
	s.log.Info("net-helper capture active", "interface", capture.Name(), "vip", cfg.VIP.String(),
		"routes", cfg.routeStrings(), "access_grants", len(accessGrantResults))
	return &helperapi.StartResult{
		Interface: capture.Name(), Conduit: conduitPath, Token: token,
		VirtualIP: cfg.VIP.String(), Routes: cfg.routeStrings(), MTU: cfg.MTU,
		Capabilities: capabilities(), AccessGrants: accessGrantResults,
	}, nil
}

// updateAccessGrantRoutes atomically replaces the access-grant /32 plan for the
// active capture. The base overlay routes and VIP stay installed. A failure
// leaves no access-grant routes behind; the engine treats it as fatal and stops
// the capture.
func (s *Server) updateAccessGrantRoutes(conn net.Conn, raw []helperapi.AccessGrantRoutePlan) (*helperapi.UpdateAccessGrantRoutesResult, *rpc.Error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	a := s.active
	s.mu.Unlock()
	if a == nil {
		return nil, &rpc.Error{Code: "not_ready", Message: "no capture is active"}
	}
	if a.owner != conn {
		return nil, &rpc.Error{Code: "not_owner", Message: "only the owning control connection may update access grants"}
	}
	plans, err := parseAccessGrantPlans(a.cfg.Routes, a.cfg.VIP, raw)
	if err != nil {
		return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}
	}
	results, err := applyAccessGrantPlans(a.capture, plans)
	if err != nil {
		a.setAccessGrantAccess(nil)
		return nil, &rpc.Error{Code: "start_failed", Message: err.Error()}
	}
	a.cfg.AccessGrants = plans
	a.setAccessGrantAccess(results)
	j := &journal{
		State: "active", Interface: a.capture.Name(), VirtualIP: a.cfg.VIP.String(),
		Routes: a.cfg.routeStrings(), AccessGrantRoutes: a.capture.AccessGrantRoutes(), Conduit: a.conduitPath,
	}
	if err := s.store.save(j); err != nil {
		_ = a.capture.Close()
		a.setAccessGrantAccess(nil)
		return nil, &rpc.Error{Code: "internal", Message: err.Error()}
	}
	s.log.Info("net-helper access-grant routes updated", "interface", a.capture.Name(), "access_grants", len(results))
	return &helperapi.UpdateAccessGrantRoutesResult{AccessGrants: results}, nil
}

func (s *Server) stopOwner(conn net.Conn) {
	s.mu.Lock()
	a := s.active
	s.mu.Unlock()
	if a != nil && a.owner == conn {
		s.stopActive("control connection closed")
	}
}

func (s *Server) stopActive(reason string) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	a := s.active
	s.mu.Unlock()
	if a == nil {
		return
	}
	a.stopCapture(reason)
}

func (s *Server) clearActive(a *activeCapture) {
	s.mu.Lock()
	if s.active == a {
		s.active = nil
	}
	s.mu.Unlock()
}

func (s *Server) status() helperapi.Status {
	st := helperapi.Status{
		Version: s.cfg.Version, Platform: s.cfg.Platform, State: "inactive",
		Capabilities: capabilities(),
	}
	s.mu.Lock()
	a := s.active
	s.mu.Unlock()
	if a == nil {
		return st
	}
	st.State = "active"
	st.VirtualIP = a.cfg.VIP.String()
	st.Interface = a.capture.Name()
	st.Routes = a.cfg.routeStrings()
	st.Conduit = a.conduitPath
	st.MTU = a.cfg.MTU
	st.AccessGrants = a.accessGrantResultsSnapshot()
	st.BytesUp = a.bytesUp.Load()
	st.BytesDown = a.bytesDown.Load()
	st.PacketsUp = a.packetsUp.Load()
	st.PacketsDown = a.packetsDown.Load()
	return st
}

func validateSocketPath(path string) error {
	if path == "" {
		return errors.New("path is required")
	}
	// Linux sun_path is 108 bytes including the NUL; keep a conservative cap
	// that also works on macOS (104).
	if len(path) > 100 {
		return fmt.Errorf("path is too long (%d bytes)", len(path))
	}
	return nil
}

func removeStaleSocket(path string) error {
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if conn, err := net.DialTimeout("unix", path, 250*time.Millisecond); err == nil {
		_ = conn.Close()
		return fmt.Errorf("conduit %s is already in use", path)
	}
	return os.Remove(path)
}

func removeSocketIfOwned(path string) {
	if path == "" {
		return
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return
	}
	_ = os.Remove(path)
}

// ListenControl creates the token-protected control socket with user-only
// permissions, refusing to steal a live endpoint.
func ListenControl(endpoint string, owner *uint32) (net.Listener, error) {
	if err := validateSocketPath(endpoint); err != nil {
		return nil, err
	}
	dir := filepath.Dir(endpoint)
	if err := prepareRuntimeDir(dir, owner); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(endpoint); err == nil {
		if conn, derr := net.DialTimeout("unix", endpoint, 250*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("net-helper control endpoint %s is already in use", endpoint)
		}
		if err := os.Remove(endpoint); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, err
	}
	if err := chownSocket(endpoint, owner); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, err
	}
	return &cleanupListener{Listener: ln, path: endpoint}, nil
}

// prepareRuntimeDir creates a directory accessible only by the authorized
// local user. The state/journal directory stays root-only and must be separate.
func prepareRuntimeDir(dir string, owner *uint32) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if owner != nil {
		if err := os.Chown(dir, int(*owner), -1); err != nil {
			return err
		}
	}
	return nil
}

func chownSocket(path string, owner *uint32) error {
	if owner == nil {
		return nil
	}
	return os.Chown(path, int(*owner), -1)
}

type cleanupListener struct {
	net.Listener
	path string
	once sync.Once
}

func (l *cleanupListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { _ = os.Remove(l.path) })
	return err
}
