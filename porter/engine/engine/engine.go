// Package engine 编排设备身份、中心协议、网关代理与本地 SOCKS5。
package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/porter/engine/center"
	"github.com/lanmusec/teleporter/porter/engine/device"
	"github.com/lanmusec/teleporter/porter/engine/gateway"
	"github.com/lanmusec/teleporter/porter/engine/httpproxy"
	"github.com/lanmusec/teleporter/porter/engine/socks5"
	"github.com/lanmusec/teleporter/porter/engine/transport"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
)

const (
	StateLocked       = "locked"
	StateEnrolling    = "enrolling"
	StateConnecting   = "connecting"
	StateOnline       = "online"
	StateUnauthorized = "unauthorized"
	StateError        = "error"
)

const (
	defaultRenewInterval = 20 * time.Minute
	minRetryInterval     = 15 * time.Second
	maxRetryInterval     = 5 * time.Minute
)

const (
	defaultSocksListen = "127.0.0.1:1080"
	defaultHTTPListen  = "127.0.0.1:1081"
)

type Settings struct {
	SocksListen      string
	HTTPListen       string
	PreferredGateway string
	DisableUDP       bool
}

type EnrollParams struct {
	Center     string
	Username   string
	Password   string
	DeviceName string
	Platform   string
	// DeviceKey 可选（二进制）：重试绑定时复用已有密钥。
	DeviceKey crypto.PrivKey
}

type UnlockParams struct {
	Center     string
	DeviceKey  crypto.PrivKey
	Credential *protocol.DeviceCredential
}

type NetworkView struct {
	UID            uint64 `json:"uid"`
	ID             string `json:"id"`
	Name           string `json:"name"`
	PolicyRevision uint64 `json:"policy_revision"`
}

type GatewayView struct {
	PeerID      string   `json:"peer_id"`
	NetworkUID  uint64   `json:"network_uid"`
	Addrs       []string `json:"addrs,omitempty"`
	RelayAddrs  []string `json:"relay_addrs,omitempty"`
	EgressCIDRs []string `json:"egress_cidrs,omitempty"`
	Version     string   `json:"version,omitempty"`
	LatencyMs   uint32   `json:"latency_ms,omitempty"`
}

type Status struct {
	State               string        `json:"state"`
	SocksAddr           string        `json:"socks_addr,omitempty"`
	HTTPAddr            string        `json:"http_addr,omitempty"`
	DeviceID            uint64        `json:"device_id,omitempty"`
	UserID              uint64        `json:"user_id,omitempty"`
	PeerID              string        `json:"peer_id,omitempty"`
	CredentialExpiresAt int64         `json:"credential_expires_at,omitempty"`
	Networks            []NetworkView `json:"networks,omitempty"`
	Gateways            []GatewayView `json:"gateways,omitempty"`
	LastError           string        `json:"last_error,omitempty"`
	TrafficUp           uint64        `json:"traffic_up"`
	TrafficDown         uint64        `json:"traffic_down"`
}

type UnlockResult struct {
	Status     Status `json:"status"`
	Credential string `json:"credential"`
}

type EnrollResult struct {
	Status          Status `json:"status"`
	DeviceKey       string `json:"device_key"`        // base64，Electron safeStorage 保存
	Credential      string `json:"credential"`        // base64 DeviceCredential
	CenterPublicKey string `json:"center_public_key"` // base64
}

type Engine struct {
	log      *slog.Logger
	settings Settings

	mu            sync.Mutex
	emitMu        sync.RWMutex
	state         string
	lastErr       string
	priv          crypto.PrivKey
	cred          *protocol.DeviceCredential
	center        *center.Client
	nets          []*protocol.NetworkInfo
	gws           []*protocol.GatewayInfo
	tr            *transport.Client
	dialer        *gateway.Dialer
	socks         *socks5.Server
	socksAddr     string
	httpProxy     *httpproxy.Server
	httpAddr      string
	refreshCancel context.CancelFunc
	latencies     map[string]uint32
	udpEnabled    bool
	emit          func(event string, data any)

	trafficUp   atomic.Uint64
	trafficDown atomic.Uint64
}

func New(settings Settings, log *slog.Logger) (*Engine, error) {
	if log == nil {
		return nil, errors.New("engine: logger is required")
	}
	if settings.SocksListen == "" {
		settings.SocksListen = defaultSocksListen
	}
	if settings.HTTPListen == "" {
		settings.HTTPListen = defaultHTTPListen
	}
	if err := validateLoopbackListen("socks", settings.SocksListen); err != nil {
		return nil, err
	}
	if err := validateLoopbackListen("http", settings.HTTPListen); err != nil {
		return nil, err
	}
	e := &Engine{settings: settings, state: StateLocked, udpEnabled: !settings.DisableUDP}
	e.log = slog.New(&eventLogHandler{inner: log.Handler(), engine: e})
	return e, nil
}

func validateLoopbackListen(name, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("engine: invalid %s listen %q: %w", name, addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("engine: %s listen must bind to loopback, got %q", name, addr)
	}
	if _, err := strconv.ParseUint(portStr, 10, 16); err != nil {
		return fmt.Errorf("engine: invalid %s listen port %q", name, portStr)
	}
	return nil
}

func (e *Engine) SetEmitter(fn func(event string, data any)) {
	e.emitMu.Lock()
	e.emit = fn
	e.emitMu.Unlock()
}

func (e *Engine) emitCredential(cred *protocol.DeviceCredential) {
	raw, err := devicecred.Encode(cred)
	if err != nil {
		e.log.Warn("encode refreshed credential", "err", err)
		return
	}
	e.emitEvent("credential.updated", map[string]string{
		"credential": base64.StdEncoding.EncodeToString(raw),
	})
}

func (e *Engine) emitEvent(event string, data any) {
	e.emitMu.RLock()
	fn := e.emit
	e.emitMu.RUnlock()
	if fn != nil {
		fn(event, data)
	}
}

// eventLogHandler 将 engine 日志写入本地 stderr，同时作为 log 事件发送给控制通道。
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

func (e *Engine) Traffic() (up, down uint64) {
	return e.trafficUp.Load(), e.trafficDown.Load()
}

func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{
		State:       e.state,
		SocksAddr:   e.socksAddr,
		HTTPAddr:    e.httpAddr,
		LastError:   e.lastErr,
		TrafficUp:   e.trafficUp.Load(),
		TrafficDown: e.trafficDown.Load(),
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
	for _, n := range e.nets {
		st.Networks = append(st.Networks, NetworkView{
			UID: n.Uid, ID: n.Id, Name: n.Name, PolicyRevision: n.PolicyRevision,
		})
	}
	for _, g := range e.gws {
		pid := peer.ID(g.PeerId).String()
		st.Gateways = append(st.Gateways, GatewayView{
			PeerID: pid, NetworkUID: g.NetworkUid, Addrs: g.Addrs,
			RelayAddrs: g.RelayAddrs, EgressCIDRs: g.EgressCidrs, Version: g.Version,
			LatencyMs: e.latencies[pid],
		})
	}
	return st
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
	tr, err := transport.New(priv, e.log)
	if err != nil {
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	cli, err := center.New(tr.Host(), p.Center, e.log)
	if err != nil {
		tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "invalid_center", Message: err.Error()}
	}
	resp, err := cli.Enroll(ctx, center.EnrollParams{
		Username: p.Username, Password: p.Password, DeviceName: p.DeviceName,
		Platform: p.Platform, DevicePrivateKey: priv,
	})
	if err != nil {
		tr.Close()
		code, msg := mapCenterError(err)
		e.setState(StateError, msg)
		return nil, &Error{Code: code, Message: msg}
	}
	if resp.Credential == nil {
		tr.Close()
		e.setState(StateError, "center returned no device credential")
		return nil, &Error{Code: "internal", Message: "center returned no device credential"}
	}
	keyB, err := device.Marshal(priv)
	if err != nil {
		tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	credB, err := devicecred.Encode(resp.Credential)
	if err != nil {
		tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	if err := e.activate(tr, cli, priv, resp.Credential, resp.Networks, resp.Gateways); err != nil {
		tr.Close()
		e.setState(StateError, err.Error())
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

	tr, err := transport.New(p.DeviceKey, e.log)
	if err != nil {
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	cli, err := center.New(tr.Host(), p.Center, e.log)
	if err != nil {
		tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "invalid_center", Message: err.Error()}
	}
	resp, err := cli.Refresh(ctx, p.DeviceKey, p.Credential)
	if err != nil {
		tr.Close()
		code, msg := mapCenterError(err)
		state := StateError
		if code == "credential_expired" || code == "device_revoked" || code == "unauthorized" {
			state = StateUnauthorized
		}
		e.setState(state, msg)
		return nil, &Error{Code: code, Message: msg}
	}
	if resp.Credential == nil {
		tr.Close()
		e.setState(StateError, "center returned no device credential")
		return nil, &Error{Code: "internal", Message: "center returned no device credential"}
	}
	if err := e.activate(tr, cli, p.DeviceKey, resp.Credential, resp.Networks, resp.Gateways); err != nil {
		tr.Close()
		e.setState(StateError, err.Error())
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	credB, err := devicecred.Encode(resp.Credential)
	if err != nil {
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	return &UnlockResult{
		Status:     e.Status(),
		Credential: base64.StdEncoding.EncodeToString(credB),
	}, nil
}

// activate 安装已解锁会话并启动本地 SOCKS5、HTTP 代理与凭据续签循环。
func (e *Engine) activate(tr *transport.Client, cli *center.Client, priv crypto.PrivKey, cred *protocol.DeviceCredential, nets []*protocol.NetworkInfo, gws []*protocol.GatewayInfo) error {
	catalog, err := gateway.NewCatalog(gws, e.settings.PreferredGateway)
	if err != nil {
		return err
	}
	dialer := gateway.NewDialer(tr, priv, cred, catalog, e.log)
	counting := &countingDialer{engine: e, inner: dialer}
	socks, err := socks5.New(counting, e.settings.SocksListen, e.log)
	if err != nil {
		return err
	}
	httpProxy, err := httpproxy.New(counting, e.settings.HTTPListen, e.log)
	if err != nil {
		_ = socks.Close()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.mu.Lock()
	e.tr = tr
	e.center = cli
	e.priv = priv
	e.cred = cred
	e.nets = nets
	e.gws = gws
	e.dialer = dialer
	e.socks = socks
	e.socksAddr = socks.Addr()
	e.httpProxy = httpProxy
	e.httpAddr = httpProxy.Addr()
	e.refreshCancel = cancel
	e.state = StateOnline
	e.lastErr = ""
	e.mu.Unlock()

	go func() {
		if err := socks.Serve(ctx); err != nil {
			e.localProxyFailed("socks", err)
		}
	}()
	go func() {
		if err := httpProxy.Serve(ctx); err != nil {
			e.localProxyFailed("http", err)
		}
	}()
	go e.refreshLoop(ctx)
	e.emitCredential(cred)
	e.emitEvent("status.changed", e.Status())
	e.emitEvent("device.changed", e.Status())
	go e.measureLatencies(tr, gws)
	return nil
}

func (e *Engine) localProxyFailed(name string, err error) {
	e.log.Error("local proxy server exited", "proxy", name, "err", err)
	e.stopSession()
	e.setState(StateError, fmt.Sprintf("本地 %s 代理异常退出：%v", name, err))
}

func (e *Engine) Refresh(ctx context.Context) (*Status, error) {
	e.mu.Lock()
	cli, priv, cred := e.center, e.priv, e.cred
	e.mu.Unlock()
	if cli == nil || priv == nil || cred == nil {
		return nil, &Error{Code: "not_unlocked", Message: "engine is not unlocked"}
	}
	resp, err := cli.Refresh(ctx, priv, cred)
	if err != nil {
		code, msg := mapCenterError(err)
		if code == "credential_expired" || code == "device_revoked" || code == "unauthorized" {
			e.stopSession()
			e.setState(StateUnauthorized, msg)
		}
		return nil, &Error{Code: code, Message: msg}
	}
	if err := e.applyRefresh(resp); err != nil {
		return nil, &Error{Code: "internal", Message: err.Error()}
	}
	st := e.Status()
	return &st, nil
}

func (e *Engine) applyRefresh(resp *protocol.RefreshResponse) error {
	catalog, err := gateway.NewCatalog(resp.Gateways, e.settings.PreferredGateway)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.cred = resp.Credential
	e.nets = resp.Networks
	e.gws = resp.Gateways
	if e.dialer != nil && e.priv != nil {
		e.dialer.Update(catalog, e.priv, resp.Credential)
	}
	e.state = StateOnline
	e.lastErr = ""
	tr := e.tr
	e.mu.Unlock()
	e.emitCredential(resp.Credential)
	e.emitEvent("device.changed", e.Status())
	e.emitEvent("status.changed", e.Status())
	if tr != nil {
		go e.measureLatencies(tr, resp.Gateways)
	}
	return nil
}

func (e *Engine) refreshLoop(ctx context.Context) {
	interval := defaultRenewInterval
	backoff := minRetryInterval
	for {
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		e.mu.Lock()
		cli, priv, cred := e.center, e.priv, e.cred
		e.mu.Unlock()
		if cli == nil || priv == nil || cred == nil {
			return
		}
		resp, err := cli.Refresh(ctx, priv, cred)
		if err != nil {
			code, msg := mapCenterError(err)
			if code == "credential_expired" || code == "device_revoked" || code == "unauthorized" {
				e.stopSession()
				e.setState(StateUnauthorized, msg)
				return
			}
			e.log.Warn("credential refresh failed", "err", err, "retry_in", backoff.String())
			interval = backoff
			backoff = min(backoff*2, maxRetryInterval)
			continue
		}
		if err := e.applyRefresh(resp); err != nil {
			e.log.Warn("apply refreshed directory", "err", err)
			interval = backoff
			backoff = min(backoff*2, maxRetryInterval)
			continue
		}
		backoff = minRetryInterval
		interval = time.Duration(resp.RenewIntervalSec) * time.Second
		if interval <= 0 {
			interval = defaultRenewInterval
		}
	}
}

// measureLatencies 探测各网关 RTT 并更新状态；失败时保留无延迟显示。
func (e *Engine) measureLatencies(tr *transport.Client, gws []*protocol.GatewayInfo) {
	if tr == nil || len(gws) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lat := make(map[string]uint32, len(gws))
	for _, g := range gws {
		id, err := peer.IDFromBytes(g.PeerId)
		if err != nil {
			continue
		}
		if err := tr.Connect(ctx, id, g.Addrs); err != nil && len(g.RelayAddrs) > 0 {
			_ = tr.Connect(ctx, id, g.RelayAddrs)
		}
		rtt, err := tr.Ping(ctx, id, 3*time.Second)
		if err != nil {
			continue
		}
		ms := uint32(rtt.Milliseconds())
		if ms == 0 {
			ms = 1
		}
		lat[id.String()] = ms
	}
	e.mu.Lock()
	e.latencies = lat
	e.mu.Unlock()
	e.emitEvent("device.changed", e.Status())
}

func (e *Engine) stopSession() {
	e.mu.Lock()
	cancel := e.refreshCancel
	socks := e.socks
	httpProxy := e.httpProxy
	tr := e.tr
	e.refreshCancel = nil
	e.socks = nil
	e.httpProxy = nil
	e.tr = nil
	e.dialer = nil
	e.center = nil
	e.cred = nil
	e.nets = nil
	e.gws = nil
	e.socksAddr = ""
	e.httpAddr = ""
	e.state = StateLocked
	e.lastErr = ""
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if httpProxy != nil {
		_ = httpProxy.Close()
	}
	if socks != nil {
		_ = socks.Close()
	}
	if tr != nil {
		_ = tr.Close()
	}
}

func (e *Engine) Lock() Status {
	e.stopSession()
	e.setState(StateLocked, "")
	return e.Status()
}

func (e *Engine) Shutdown() {
	e.stopSession()
	e.setState("stopped", "")
}

func mapCenterError(err error) (string, string) {
	var ce *center.Error
	if errors.As(err, &ce) {
		switch ce.Code {
		case "CODE_INVALID_CREDENTIALS":
			return "invalid_credentials", "用户名或密码错误"
		case "CODE_ACCOUNT_LOCKED":
			return "account_locked", "尝试次数过多，请稍后重试"
		case "CODE_RATE_LIMITED":
			return "rate_limited", "请求过于频繁，请稍后重试"
		case "CODE_DEVICE_CONFLICT":
			return "device_conflict", "设备已绑定到其他账号"
		case "CODE_CREDENTIAL_EXPIRED":
			return "credential_expired", "设备凭据已过期，请重新绑定"
		case "CODE_DEVICE_REVOKED":
			return "device_revoked", "设备已被吊销"
		case "CODE_UNAUTHORIZED":
			return "unauthorized", "设备未授权或账号已禁用"
		case "CODE_PASSWORD_CHANGE_REQUIRED":
			return "password_change_required", "请先在浏览器控制台修改密码"
		case "CODE_INVALID_REQUEST":
			return "invalid_request", ce.Message
		default:
			return "center_error", ce.Message
		}
	}
	return "center_unreachable", fmt.Sprintf("无法连接中心：%v", err)
}

type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }
