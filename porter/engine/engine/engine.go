// Package engine orchestrates the overlay client session: device identity,
// center enrollment/refresh, join/heartbeat/sync and the TUN data path.
package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"

	"github.com/lanmusec/teleporter/porter/engine/center"
	"github.com/lanmusec/teleporter/porter/engine/device"
	"github.com/lanmusec/teleporter/porter/engine/transport"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/overlayclient"
	"github.com/lanmusec/teleporter/shared/p2p"
)

const (
	StateLocked       = "locked"
	StateEnrolling    = "enrolling"
	StateConnecting   = "connecting"
	StateOnline       = "online"
	StateUnauthorized = "unauthorized"
	StateError        = "error"
	StateStopped      = "stopped"
)

const (
	defaultTunName = "tporter0"
	defaultMTU     = 1350
)

type Settings struct {
	// EnableCapture creates a local Linux TUN inside the engine. The Electron
	// app uses the privileged net-helper conduit instead; this mode is for
	// headless Linux development and E2E.
	EnableCapture bool
	TunName       string
	MTU           int

	// HelperSocket selects the privileged net-helper capture backend. When set,
	// the helper owns the TUN/routes and the engine only exchanges packets over
	// the authenticated conduit. HelperToken is the local control token.
	HelperSocket string
	HelperToken  string

	// RelayOnly disables DCUtR direct data paths and accepts only relay streams.
	RelayOnly bool
}

type EnrollParams struct {
	Center     string
	Username   string
	Password   string
	DeviceName string
	Platform   string
	DeviceKey  crypto.PrivKey
}

type UnlockParams struct {
	Center     string
	DeviceKey  crypto.PrivKey
	Credential *proto.DeviceCredential
}

type NetworkView struct {
	UID            uint64 `json:"uid"`
	ID             string `json:"id"`
	Name           string `json:"name"`
	PolicyRevision uint64 `json:"policy_revision"`
}

type RouteView struct {
	VirtualPrefix      string   `json:"virtual_prefix"`
	NetworkUID         uint64   `json:"network_uid"`
	GatewayPeer        string   `json:"gateway_peer,omitempty"`
	GatewayDisplayName string   `json:"gateway_display_name,omitempty"`
	RelayAddrs         []string `json:"relay_addrs,omitempty"`
}

// AccessGrantView is an administrator-named accessible resource visible to this device.
// AccessAddress is the center recommendation until the local helper reports its
// final choice; RouteState then becomes active or fallback.
type AccessGrantView struct {
	ID             uint64 `json:"id,omitempty"`
	Name           string `json:"name"`
	VirtualAddress string `json:"virtual_address"`
	RealAddress    string `json:"real_address,omitempty"`
	AccessAddress  string `json:"access_address,omitempty"`
	AccessMode     string `json:"access_mode,omitempty"`
	NetworkUID     uint64 `json:"network_uid"`
	GatewayPeer    string `json:"gateway_peer,omitempty"`
	Region         string `json:"region,omitempty"`
	Conflict       bool   `json:"conflict,omitempty"`
	RouteState     string `json:"route_state,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

type GatewayView struct {
	PeerID      string   `json:"peer_id"`
	DisplayName string   `json:"display_name,omitempty"`
	NetworkUID  uint64   `json:"network_uid"`
	Region      string   `json:"region,omitempty"`
	Addrs       []string `json:"addrs,omitempty"`
	RelayAddrs  []string `json:"relay_addrs,omitempty"`
	ForwardMode string   `json:"forward_mode,omitempty"`
}

// GatewayDataState is the local relay data-channel state for one gateway.
type GatewayDataState struct {
	PeerID    string `json:"peer_id"`
	State     string `json:"state"`
	Path      string `json:"path,omitempty"`
	LastError string `json:"last_error,omitempty"`
	UpdatedAt int64  `json:"updated_at"`
}

type Status struct {
	State               string             `json:"state"`
	RelayOnly           bool               `json:"relay_only,omitempty"`
	DeviceID            uint64             `json:"device_id,omitempty"`
	UserID              uint64             `json:"user_id,omitempty"`
	PeerID              string             `json:"peer_id,omitempty"`
	CredentialExpiresAt int64              `json:"credential_expires_at,omitempty"`
	VirtualIP           string             `json:"virtual_ip,omitempty"`
	Networks            []NetworkView      `json:"networks,omitempty"`
	Routes              []RouteView        `json:"routes,omitempty"`
	AccessGrants        []AccessGrantView  `json:"access_grants,omitempty"`
	Gateways            []GatewayView      `json:"gateways,omitempty"`
	GatewayStates       []GatewayDataState `json:"gateway_states,omitempty"`
	PolicyRevision      uint64             `json:"policy_revision,omitempty"`
	ActiveRelay         string             `json:"active_relay,omitempty"`
	ActiveRelayName     string             `json:"active_relay_name,omitempty"`
	// RelayNames maps a full relay multiaddr to its center-managed display name.
	RelayNames   map[string]string `json:"relay_names,omitempty"`
	CaptureState string            `json:"capture_state,omitempty"`
	LastError    string            `json:"last_error,omitempty"`
	TrafficUp    uint64            `json:"traffic_up"`
	TrafficDown  uint64            `json:"traffic_down"`
	// Access-grant route counts describe the effective access mode: real /32
	// routes installed by the helper, access grants reached through a virtual
	// address, helper fallbacks and unavailable access grants. Conflicts counts
	// access grants whose real /32 is duplicated or conflicting on this device.
	AccessGrantRoutesReal     int `json:"access_grant_routes_real"`
	AccessGrantRoutesVirtual  int `json:"access_grant_routes_virtual"`
	AccessGrantRouteFallbacks int `json:"access_grant_route_fallbacks"`
	AccessGrantRouteFailures  int `json:"access_grant_route_failures"`
	AccessGrantConflicts      int `json:"access_grant_conflicts"`
}

type UnlockResult struct {
	Status     Status `json:"status"`
	Credential string `json:"credential"`
}

type EnrollResult struct {
	Status          Status `json:"status"`
	DeviceKey       string `json:"device_key"`
	Credential      string `json:"credential"`
	CenterPublicKey string `json:"center_public_key"`
}

type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

type Engine struct {
	log      *slog.Logger
	settings Settings

	mu              sync.Mutex
	emitMu          sync.RWMutex
	state           string
	lastErr         string
	priv            crypto.PrivKey
	cred            *proto.DeviceCredential
	centerPub       crypto.PubKey
	center          *center.Client
	overlay         *overlayclient.Client
	tr              *transport.Client
	gater           *p2p.RelayOnlyGater
	centerAddr      string
	nets            []*proto.NetworkInfo
	vip             netip.Addr
	routes          []RouteView
	accessGrants    []AccessGrantView
	gateways        []GatewayView
	gatewayStates   map[string]GatewayDataState
	revision        uint64
	activeRelay     string
	activeRelayName string
	relayNames      map[string]string
	captureState    string
	session         *session
	cancel          context.CancelFunc
	done            chan struct{}
	emit            func(event string, data any)
	policyRevision  uint64

	trafficUp   atomic.Uint64
	trafficDown atomic.Uint64
}

func New(settings Settings, log *slog.Logger) (*Engine, error) {
	if log == nil {
		return nil, errors.New("engine: logger is required")
	}
	if settings.TunName == "" {
		settings.TunName = defaultTunName
	}
	if settings.MTU == 0 {
		settings.MTU = defaultMTU
	}
	if settings.MTU < 576 || settings.MTU > 9000 {
		return nil, fmt.Errorf("engine: invalid MTU %d", settings.MTU)
	}
	if settings.HelperSocket != "" {
		if settings.EnableCapture {
			return nil, errors.New("engine: EnableCapture and HelperSocket are mutually exclusive")
		}
		if settings.HelperToken == "" {
			return nil, errors.New("engine: helper token is required with HelperSocket")
		}
	} else if settings.HelperToken != "" {
		return nil, errors.New("engine: helper token requires HelperSocket")
	}
	e := &Engine{settings: settings, state: StateLocked, captureState: "disabled"}
	e.log = slog.New(&eventLogHandler{inner: log.Handler(), engine: e})
	return e, nil
}

func (e *Engine) SetEmitter(fn func(event string, data any)) {
	e.emitMu.Lock()
	e.emit = fn
	e.emitMu.Unlock()
}

func (e *Engine) emitEvent(event string, data any) {
	e.emitMu.RLock()
	fn := e.emit
	e.emitMu.RUnlock()
	if fn != nil {
		fn(event, data)
	}
}

func (e *Engine) emitCredential(cred *proto.DeviceCredential) {
	raw, err := devicecred.Encode(cred)
	if err != nil {
		e.log.Warn("encode refreshed credential", "err", err)
		return
	}
	e.emitEvent("credential.updated", map[string]string{
		"credential": base64.StdEncoding.EncodeToString(raw),
	})
}

func (e *Engine) setState(state, lastErr string) {
	e.mu.Lock()
	e.state = state
	e.lastErr = lastErr
	e.mu.Unlock()
	e.emitEvent("status.changed", e.Status())
	if lastErr != "" {
		e.emitEvent("error", map[string]string{"message": lastErr})
	}
}

// reportGatewayState records the relay data-channel state for one gateway and
// publishes it with the next status event. The raw error is only logged; the
// UI receives a sanitized status.
func (e *Engine) reportGatewayState(id, state, lastErr string) {
	if id == "" {
		return
	}
	e.mu.Lock()
	if e.gatewayStates == nil {
		e.gatewayStates = make(map[string]GatewayDataState)
	}
	e.gatewayStates[id] = GatewayDataState{
		PeerID:    id,
		State:     state,
		Path:      e.gatewayStates[id].Path,
		LastError: lastErr,
		UpdatedAt: time.Now().UnixMilli(),
	}
	e.mu.Unlock()
	e.emitEvent("status.changed", e.Status())
}

// reportGatewayPath records whether the live data stream to a gateway is direct
// or relayed.
func (e *Engine) reportGatewayPath(id, path string) {
	if id == "" || path == "" {
		return
	}
	e.mu.Lock()
	if e.gatewayStates == nil {
		e.gatewayStates = make(map[string]GatewayDataState)
	}
	state := e.gatewayStates[id]
	state.PeerID = id
	state.Path = path
	if state.UpdatedAt == 0 {
		state.UpdatedAt = time.Now().UnixMilli()
	}
	e.gatewayStates[id] = state
	e.mu.Unlock()
	e.emitEvent("status.changed", e.Status())
}

func (e *Engine) clearGatewayStates() {
	e.mu.Lock()
	e.gatewayStates = nil
	e.mu.Unlock()
}

func (e *Engine) Traffic() (up, down uint64) {
	return e.trafficUp.Load(), e.trafficDown.Load()
}

func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{
		State:           e.state,
		RelayOnly:       e.settings.RelayOnly,
		VirtualIP:       e.vip.String(),
		PolicyRevision:  e.revision,
		ActiveRelay:     e.activeRelay,
		ActiveRelayName: e.activeRelayName,
		RelayNames:      cloneStrings(e.relayNames),
		CaptureState:    e.captureState,
		LastError:       e.lastErr,
		TrafficUp:       e.trafficUp.Load(),
		TrafficDown:     e.trafficDown.Load(),
		Networks:        append([]NetworkView(nil), networkViews(e.nets)...),
		Routes:          append([]RouteView(nil), e.routes...),
		AccessGrants:    append([]AccessGrantView(nil), e.accessGrants...),
		Gateways:        append([]GatewayView(nil), e.gateways...),
	}
	if len(e.gatewayStates) > 0 {
		st.GatewayStates = make([]GatewayDataState, 0, len(e.gatewayStates))
		for _, state := range e.gatewayStates {
			st.GatewayStates = append(st.GatewayStates, state)
		}
	}
	if e.vip == (netip.Addr{}) {
		st.VirtualIP = ""
	}
	if e.priv != nil {
		if id, err := device.PeerID(e.priv); err == nil {
			st.PeerID = id.String()
		}
	}
	if e.cred != nil {
		st.DeviceID = e.cred.DeviceId
		st.UserID = e.cred.UserId
		st.CredentialExpiresAt = e.cred.ExpiresAt
	}
	st.AccessGrantRoutesReal, st.AccessGrantRoutesVirtual, st.AccessGrantRouteFallbacks,
		st.AccessGrantRouteFailures, st.AccessGrantConflicts = accessGrantRouteCounts(e.accessGrants)
	return st
}

func cloneStrings(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func networkViews(nets []*proto.NetworkInfo) []NetworkView {
	out := make([]NetworkView, 0, len(nets))
	for _, n := range nets {
		if n == nil {
			continue
		}
		out = append(out, NetworkView{UID: n.Uid, ID: n.Id, Name: n.Name, PolicyRevision: n.PolicyRevision})
	}
	return out
}

func (e *Engine) Enroll(ctx context.Context, p EnrollParams) (*EnrollResult, error) {
	if p.Center == "" || p.Username == "" || p.Password == "" || p.DeviceName == "" {
		return nil, &Error{Code: "invalid_request", Message: "center, username, password and device_name are required"}
	}
	e.stopSession()
	e.setState(StateEnrolling, "")

	priv := p.DeviceKey
	if priv == nil {
		var err error
		priv, err = device.Generate()
		if err != nil {
			e.setState(StateError, err.Error())
			return nil, &Error{Code: "internal", Message: err.Error()}
		}
	}
	gater := p2p.NewOverlayGater(!e.settings.RelayOnly)
	tr, err := transport.NewWithOptions(priv, e.log, transport.Options{
		Gater: gater, Direct: !e.settings.RelayOnly,
	})
	if err != nil {
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	cli, err := center.New(tr.Host(), p.Center, e.log)
	if err != nil {
		_ = tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "invalid_center", Message: err.Error()}
	}
	resp, err := cli.Enroll(ctx, center.EnrollParams{
		Username: p.Username, Password: p.Password, DeviceName: p.DeviceName,
		Platform: p.Platform, DevicePrivateKey: priv,
	})
	if err != nil {
		_ = tr.Close()
		code, msg := mapCenterError(err)
		e.setState(StateError, msg)
		return nil, &Error{Code: code, Message: msg}
	}
	if resp.Credential == nil {
		_ = tr.Close()
		e.setState(StateError, "center returned no device credential")
		return nil, &Error{Code: "internal", Message: "center returned no device credential"}
	}
	if len(resp.CenterPublicKey) > 0 {
		pub, err := crypto.UnmarshalPublicKey(resp.CenterPublicKey)
		if err != nil {
			_ = tr.Close()
			e.setState(StateError, "center public key is invalid")
			return nil, &Error{Code: "internal", Message: "center public key is invalid"}
		}
		if err := devicecred.VerifyForPeer(pub, resp.Credential, tr.PeerID(), time.Now()); err != nil {
			_ = tr.Close()
			e.setState(StateError, err.Error())
			return nil, &Error{Code: "credential_invalid", Message: err.Error()}
		}
		e.mu.Lock()
		e.centerPub = pub
		e.mu.Unlock()
	}

	oc, err := overlayclient.New(overlayclient.Options{Host: tr.Host(), Endpoints: []string{p.Center}, Logger: e.log})
	if err != nil {
		_ = tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "invalid_center", Message: err.Error()}
	}
	e.mu.Lock()
	e.priv = priv
	e.cred = resp.Credential
	e.nets = resp.Networks
	e.tr = tr
	e.gater = gater
	e.center = cli
	e.overlay = oc
	e.centerAddr = p.Center
	e.mu.Unlock()

	if err := e.startSession(ctx); err != nil {
		// Enrollment succeeded (the device key/credential are valid); keep them
		// available to the app so it can retry Unlock later.
		e.stopSessionKeepIdentity()
		e.setState(StateError, err.Error())
	} else {
		e.emitCredential(resp.Credential)
	}

	keyB, err := device.Marshal(priv)
	if err != nil {
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	credB, err := devicecred.Encode(resp.Credential)
	if err != nil {
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	return &EnrollResult{
		Status:          e.Status(),
		DeviceKey:       base64.StdEncoding.EncodeToString(keyB),
		Credential:      base64.StdEncoding.EncodeToString(credB),
		CenterPublicKey: base64.StdEncoding.EncodeToString(resp.CenterPublicKey),
	}, nil
}

func (e *Engine) Unlock(ctx context.Context, p UnlockParams) (*UnlockResult, error) {
	if p.Center == "" || p.DeviceKey == nil || p.Credential == nil {
		return nil, &Error{Code: "invalid_request", Message: "center, device key and credential are required"}
	}
	e.stopSession()
	e.setState(StateConnecting, "")

	gater := p2p.NewOverlayGater(!e.settings.RelayOnly)
	tr, err := transport.NewWithOptions(p.DeviceKey, e.log, transport.Options{
		Gater: gater, Direct: !e.settings.RelayOnly,
	})
	if err != nil {
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	cli, err := center.New(tr.Host(), p.Center, e.log)
	if err != nil {
		_ = tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "invalid_center", Message: err.Error()}
	}
	resp, err := cli.Refresh(ctx, p.DeviceKey, p.Credential)
	if err != nil {
		_ = tr.Close()
		code, msg := mapCenterError(err)
		state := StateError
		if code == "credential_expired" || code == "device_revoked" || code == "unauthorized" {
			state = StateUnauthorized
		}
		e.setState(state, msg)
		return nil, &Error{Code: code, Message: msg}
	}
	if resp.Credential == nil {
		_ = tr.Close()
		e.setState(StateError, "center returned no device credential")
		return nil, &Error{Code: "internal", Message: "center returned no device credential"}
	}
	oc, err := overlayclient.New(overlayclient.Options{Host: tr.Host(), Endpoints: []string{p.Center}, Logger: e.log})
	if err != nil {
		_ = tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "invalid_center", Message: err.Error()}
	}
	e.mu.Lock()
	e.priv = p.DeviceKey
	e.cred = resp.Credential
	e.nets = resp.Networks
	e.tr = tr
	e.gater = gater
	e.center = cli
	e.overlay = oc
	e.centerAddr = p.Center
	e.mu.Unlock()
	if err := e.startSession(ctx); err != nil {
		e.stopSession()
		var engineErr *Error
		if errors.As(err, &engineErr) {
			e.setState(StateError, engineErr.Message)
			return nil, engineErr
		}
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "session_failed", Message: err.Error()}
	}
	credB, err := devicecred.Encode(resp.Credential)
	if err != nil {
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	return &UnlockResult{Status: e.Status(), Credential: base64.StdEncoding.EncodeToString(credB)}, nil
}

func (e *Engine) Refresh(ctx context.Context) (*Status, error) {
	e.mu.Lock()
	s := e.session
	e.mu.Unlock()
	if s == nil {
		return nil, &Error{Code: "not_unlocked", Message: "engine is not unlocked"}
	}
	if err := e.refreshCredential(ctx); err != nil {
		code, msg := mapCenterError(err)
		if code == "credential_expired" || code == "device_revoked" || code == "unauthorized" {
			s.reportFatal(StateUnauthorized, msg)
		}
		return nil, &Error{Code: code, Message: msg}
	}
	st := e.Status()
	return &st, nil
}

func (e *Engine) Lock() Status {
	e.stopSession()
	e.setState(StateLocked, "")
	return e.Status()
}

func (e *Engine) Shutdown() {
	e.stopSession()
	e.setState(StateStopped, "")
}

func (e *Engine) stopSession() {
	e.teardown(false, StateLocked)
}

// stopSessionKeepIdentity tears down session resources but retains the
// device key/credential so an app can save them after a failed first connect.
func (e *Engine) stopSessionKeepIdentity() {
	e.teardown(true, StateError)
}

func (e *Engine) teardown(keepIdentity bool, finalState string) {
	e.mu.Lock()
	s := e.session
	tr := e.tr
	e.session = nil
	e.cancel, e.done = nil, nil
	e.mu.Unlock()
	if s != nil {
		s.cancel()
		<-s.done
	}
	e.mu.Lock()
	e.tr, e.center, e.overlay, e.gater = nil, nil, nil, nil
	e.centerAddr = ""
	e.vip = netip.Addr{}
	e.routes, e.accessGrants, e.gateways = nil, nil, nil
	e.gatewayStates = nil
	e.revision, e.policyRevision = 0, 0
	e.activeRelay = ""
	e.activeRelayName = ""
	e.relayNames = nil
	e.captureState = "disabled"
	e.state = finalState
	e.lastErr = ""
	if !keepIdentity {
		e.priv, e.cred, e.nets = nil, nil, nil
		e.centerPub = nil
	}
	e.mu.Unlock()
	if tr != nil {
		_ = tr.Close()
	}
}

func (e *Engine) auth(action devicecred.Action) (*proto.DeviceAuth, error) {
	e.mu.Lock()
	priv, cred, oc := e.priv, e.cred, e.overlay
	e.mu.Unlock()
	if priv == nil || cred == nil || oc == nil {
		return nil, errors.New("engine: no active credential")
	}
	raw, err := devicecred.Encode(cred)
	if err != nil {
		return nil, err
	}
	ts := time.Now().Unix()
	sig, err := devicecred.SignAuth(priv, cred, action, oc.CenterPeer().String(), ts)
	if err != nil {
		return nil, err
	}
	return &proto.DeviceAuth{Credential: raw, Timestamp: ts, Signature: sig}, nil
}

func mapCenterError(err error) (string, string) {
	if overlayCode(err) == proto.OverlayError_CODE_SESSION_SUPERSEDED {
		return "session_superseded", "this device signed in elsewhere; the session was replaced"
	}
	var ce *center.Error
	if errors.As(err, &ce) {
		switch ce.Code {
		case "CODE_INVALID_CREDENTIALS":
			return "invalid_credentials", "incorrect username or password"
		case "CODE_ACCOUNT_LOCKED":
			return "account_locked", "too many attempts; try again later"
		case "CODE_RATE_LIMITED":
			return "rate_limited", "too many requests; try again later"
		case "CODE_CREDENTIAL_EXPIRED":
			return "credential_expired", "device credential expired; bind again"
		case "CODE_DEVICE_REVOKED":
			return "device_revoked", "device has been revoked"
		case "CODE_UNAUTHORIZED":
			return "unauthorized", "device is not authorized or the account is disabled"
		case "CODE_PASSWORD_CHANGE_REQUIRED":
			return "password_change_required", "change your password in the web console first"
		case "CODE_INVALID_REQUEST":
			return "invalid_request", ce.Message
		default:
			return "center_error", ce.Message
		}
	}
	return "center_unreachable", fmt.Sprintf("cannot reach the center: %v", err)
}

// eventLogHandler mirrors engine logs to the local event stream for the UI.
type eventLogHandler struct {
	inner  slog.Handler
	engine *Engine
}

func (h *eventLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *eventLogHandler) Handle(ctx context.Context, r slog.Record) error {
	if err := h.inner.Handle(ctx, r); err != nil {
		return err
	}
	at := r.Time
	if at.IsZero() {
		at = time.Now()
	}
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		b.WriteString(" ")
		b.WriteString(a.Key)
		b.WriteString("=")
		b.WriteString(a.Value.String())
		return true
	})
	h.engine.emitEvent("log", map[string]any{
		"at": at.UnixMilli(), "source": "engine",
		"level": strings.ToLower(r.Level.String()), "message": b.String(),
	})
	return nil
}

func (h *eventLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &eventLogHandler{inner: h.inner.WithAttrs(attrs), engine: h.engine}
}

func (h *eventLogHandler) WithGroup(name string) slog.Handler {
	return &eventLogHandler{inner: h.inner.WithGroup(name), engine: h.engine}
}

func platformName() string { return runtime.GOOS }
