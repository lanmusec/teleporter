package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/shared/version"
)

// OverlayRevoker drops the overlay binding of a revoked device so gateways stop
// forwarding before the next lease/gateway sync.
type OverlayRevoker interface {
	ReleaseDevice(deviceID uint64) bool
}

// OverlayTargetManager stores per-network LAN targets and derives their
// user-based access rules for gateway sync.
type OverlayTargetManager interface {
	ListNetworkTargets(networkUID uint64) ([]overlayapi.TargetView, uint64)
	ReplaceNetworkTargets(networkUID uint64, targets []overlayapi.TargetSpec) ([]overlayapi.TargetView, uint64, error)
}

// OverlayMembership drops overlay state when network membership or a gateway
// Node changes. All methods are best effort from the HTTP layer's perspective.
type OverlayMembership interface {
	RemoveNetworkBindings(networkUID uint64, deviceIDs []uint64) ([]uint64, uint64)
	RemoveNetwork(networkUID uint64) (int, bool, uint64)
	RemoveGateway(networkUID uint64, peerID string) bool
}

// OverlayInspector exposes the current persisted overlay snapshot for the
// read-only virtual-address view. The controller serializes all networks; the
// HTTP layer filters it to the network the caller is authorized to read.
type OverlayInspector interface {
	Snapshot() ([]byte, uint64, error)
}

// OverlayStatus exposes aggregate overlay state for the public health view.
type OverlayStatus interface {
	Stats(onlineSince time.Time) overlayapi.Stats
}

// Options 是管理 API 的构造参数。
type Options struct {
	Store             store.Store
	Log               *slog.Logger
	Auth              AuthConfig
	PeerID            string
	EnrollEndpoints   []string
	OverlayStatus     OverlayStatus        // optional
	OverlayGatewayTTL time.Duration        // site online cutoff for healthz
	OverlayRevoker    OverlayRevoker       // optional
	OverlayTargets    OverlayTargetManager // optional
	OverlayMembership OverlayMembership    // optional
	OverlayInspector  OverlayInspector     // optional
}

// Handler 提供管理 API：单租户、多用户。系统管理员管理全部用户/网络/中继
// 配置/全局审计；任何已登录用户可创建网络并成为 owner；owner 可管理网络
// 成员/令牌/节点/配置；被加入网络的用户为只读成员；非成员一律 404。
//
// 认证只接受 Cookie 会话（无 Bearer/API Token）。除 GET /v1/healthz 与
// 本地登录/登出外，全部 /v1/* 均要求会话；每个请求从 users 表读取角色与
// 禁用状态。
func Handler(opts Options) (http.Handler, error) {
	if opts.Store == nil {
		return nil, errors.New("store: required")
	}
	if opts.Log == nil {
		return nil, errors.New("log: required")
	}
	authState, err := newAuthState(opts.Auth, opts.Store, opts.Log)
	if err != nil {
		return nil, err
	}

	s := opts.Store
	log := opts.Log

	// healthz 公开可配置接入端点：未配置时须编码为 []（而非 null），
	// 控制台据此判断是否可拼接安装命令。
	enrollEndpoints := opts.EnrollEndpoints
	if enrollEndpoints == nil {
		enrollEndpoints = []string{}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		rev, err := s.Revision(r.Context())
		if err != nil {
			storeErr(w, log, "healthz revision", err)
			return
		}
		body := map[string]any{
			"status":           "ok",
			"version":          version.Version,
			"revision":         rev,
			"peer_id":          opts.PeerID,
			"enroll_endpoints": enrollEndpoints,
		}
		if opts.OverlayStatus != nil {
			ttl := opts.OverlayGatewayTTL
			if ttl <= 0 {
				ttl = 90 * time.Second
			}
			body["overlay"] = opts.OverlayStatus.Stats(time.Now().Add(-ttl))
		}
		writeJSON(w, http.StatusOK, body)
	})

	// —— 认证（公开 + 会话管理）——
	mux.HandleFunc("POST /v1/auth/local/login", authState.handleLocalLogin)
	mux.HandleFunc("POST /v1/logout", authState.handleLogout)
	mux.HandleFunc("GET /v1/auth/me", authState.handleMe)
	mux.HandleFunc("PUT /v1/auth/password", authState.handleChangePassword)

	registerUserRoutes(mux, authState, opts.OverlayRevoker, log)
	registerNetworkRoutes(mux, authState, opts.OverlayMembership, opts.OverlayInspector, log)
	registerMemberRoutes(mux, authState, opts.OverlayMembership, log)
	registerDeviceRoutes(mux, authState, opts.OverlayRevoker, log)
	registerNetworkTargetRoutes(mux, authState, opts.OverlayTargets, log)
	registerAuditRoutes(mux, authState, log)

	// —— 中继（列表登录可见；配置仅管理员）——
	mux.HandleFunc("GET /v1/relays", func(w http.ResponseWriter, r *http.Request) {
		relays, err := s.ListRelays(r.Context())
		if err != nil {
			storeErr(w, log, "list relays", err)
			return
		}
		if relays == nil {
			relays = []store.Relay{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"relays": relays})
	})

	mux.HandleFunc("GET /v1/relays/config", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		rc, err := s.GetRelayConfig(r.Context())
		if err != nil {
			storeErr(w, log, "get relay config", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": rc})
	})

	mux.HandleFunc("PUT /v1/relays/config", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireAdmin(w, r)
		if !ok {
			return
		}
		var rc store.RelayConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&rc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := validateRelayConfig(rc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.UpdateRelayConfig(r.Context(), rc); err != nil {
			storeErr(w, log, "update relay config", err)
			return
		}
		authState.audit(r, "relay.config", "relay-config", map[string]any{
			"region": rc.Region, "max_reservations": rc.MaxReservations,
			"circuit_duration_sec": rc.CircuitDurationSec, "circuit_data_bytes": rc.CircuitDataBytes,
		})
		log.Info("relay config updated",
			"user", si.User.Username,
			"region", rc.Region, "max_reservations", rc.MaxReservations,
			"circuit_duration_sec", rc.CircuitDurationSec, "circuit_data_bytes", rc.CircuitDataBytes)
		writeJSON(w, http.StatusOK, map[string]any{"config": rc})
	})

	// —— 入网令牌（可见网络可读；创建/吊销仅 owner/admin）——

	mux.HandleFunc("POST /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		var req struct {
			Network string `json:"network"`
			TTLSec  int    `json:"ttl_sec"`
			Uses    int    `json:"uses"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if req.Network == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "network: required"})
			return
		}
		net, access, ok := authState.resolveNetworkAccess(w, r, req.Network)
		if !ok {
			return
		}
		if !canWriteAccess(access) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if req.TTLSec <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl_sec: must be positive"})
			return
		}
		if req.Uses <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "uses: must be positive"})
			return
		}
		plaintext, err := newEnrollToken()
		if err != nil {
			storeErr(w, log, "generate token", err)
			return
		}
		idBytes, err := newRandomHex(8)
		if err != nil {
			storeErr(w, log, "generate token id", err)
			return
		}
		sum := sha256.Sum256([]byte(plaintext))
		tok := store.Token{
			ID:         idBytes,
			NetworkUID: net.UID,
			CreatedBy:  si.User.ID,
			ExpiresAt:  time.Now().Add(time.Duration(req.TTLSec) * time.Second).UTC(),
			UsesLeft:   req.Uses,
			CreatedAt:  time.Now().UTC(),
		}
		if err := s.CreateToken(r.Context(), tok, sum[:]); err != nil {
			if errors.Is(err, store.ErrExists) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "token_exists"})
				return
			}
			storeErr(w, log, "create token", err)
			return
		}
		log.Info("enroll token created",
			"user", si.User.Username,
			"id", tok.ID, "network", net.ID, "network_uid", net.UID,
			"uses", tok.UsesLeft, "expires_at", tok.ExpiresAt)
		// 明文仅此一次返回；视图含网络 slug 与创建者信息（控制台契约）。
		view, err := authState.tokenView(r.Context(), tok)
		if err != nil {
			storeErr(w, log, "token view", err)
			return
		}
		authState.audit(r, "enroll_token.create", "token:"+tok.ID,
			map[string]any{"network": net.ID, "uses": tok.UsesLeft, "expires_at": tok.ExpiresAt})
		writeJSON(w, http.StatusOK, map[string]any{"token": view, "plaintext": plaintext})
	})

	mux.HandleFunc("GET /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		toks, err := s.ListTokens(r.Context())
		if err != nil {
			storeErr(w, log, "list tokens", err)
			return
		}
		toks, err = authState.filterVisibleTokens(r.Context(), si.User, toks)
		if err != nil {
			storeErr(w, log, "filter tokens", err)
			return
		}
		views := make([]tokenView, 0, len(toks))
		for _, tok := range toks {
			v, err := authState.tokenView(r.Context(), tok)
			if err != nil {
				storeErr(w, log, "token view", err)
				return
			}
			views = append(views, v)
		}
		writeJSON(w, http.StatusOK, map[string]any{"tokens": views})
	})

	mux.HandleFunc("DELETE /v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		id := r.PathValue("id")
		toks, err := s.ListTokens(r.Context())
		if err != nil {
			storeErr(w, log, "list tokens", err)
			return
		}
		var token store.Token
		found := false
		for _, tok := range toks {
			if tok.ID == id {
				token = tok
				found = true
				break
			}
		}
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		net, err := s.GetNetworkByUID(r.Context(), token.NetworkUID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			}
			storeErr(w, log, "load token network", err)
			return
		}
		access, err := authState.accessForNetwork(r.Context(), net, si.User)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			}
			storeErr(w, log, "token network access", err)
			return
		}
		if !canWriteAccess(access) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		if err := s.DeleteToken(r.Context(), id); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		} else if err != nil {
			storeErr(w, log, "delete token", err)
			return
		}
		authState.audit(r, "enroll_token.delete", "token:"+id,
			map[string]any{"network": net.ID, "network_uid": net.UID})
		log.Info("enroll token revoked", "user", si.User.Username, "id", id)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
	})

	return authState.wrap(mux), nil
}

func validateRelayConfig(rc store.RelayConfig) error {
	if rc.Region == "" {
		return errors.New("region: required")
	}
	if rc.MaxReservations == 0 {
		return errors.New("max_reservations: must be positive")
	}
	if err := validateCircuitLimit(rc.CircuitDurationSec, rc.CircuitDataBytes); err != nil {
		return err
	}
	return nil
}

// validateCircuitLimit 校验单电路限额。0 表示不限制；libp2p 的 RelayLimit
// 无法表达"只限时长或只限流量"（任一字段为 0 都会使电路立即失效），因此
// 两项必须同时为 0 或同时为正。
func validateCircuitLimit(durationSec uint32, dataBytes uint64) error {
	if durationSec == 0 && dataBytes == 0 {
		return nil
	}
	if durationSec == 0 || dataBytes == 0 {
		return errors.New("circuit_duration_sec and circuit_data_bytes: must both be 0 (unlimited) or both positive")
	}
	if dataBytes > math.MaxInt64 {
		return errors.New("circuit_data_bytes: too large")
	}
	return nil
}

// newEnrollToken 生成明文入网令牌（tp-enr- 前缀 + 48 hex 字符，192 bit 熵）。
func newEnrollToken() (string, error) {
	s, err := newRandomHex(24)
	if err != nil {
		return "", err
	}
	return "tp-enr-" + s, nil
}

func newRandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// tokenView 是 enroll token 的 API 视图：在 store.Token 之上补充网络 slug
// （控制台以 network 字段定位）与创建者用户名。
type tokenView struct {
	store.Token
	Network           string `json:"network"`
	CreatedBy         uint64 `json:"created_by"`
	CreatedByUsername string `json:"created_by_username,omitempty"`
}

// tokenView 组装单个令牌视图；创建者已不存在时省略用户名（存量/已删账号）。
func (a *authState) tokenView(ctx context.Context, tok store.Token) (tokenView, error) {
	v := tokenView{Token: tok, CreatedBy: tok.CreatedBy}
	net, err := a.store.GetNetworkByUID(ctx, tok.NetworkUID)
	if errors.Is(err, store.ErrNotFound) {
		return v, nil
	}
	if err != nil {
		return tokenView{}, err
	}
	v.Network = net.ID
	if tok.CreatedBy != 0 {
		u, err := a.store.GetUserByID(ctx, tok.CreatedBy)
		if err == nil {
			v.CreatedByUsername = u.Username
		} else if !errors.Is(err, store.ErrNotFound) {
			return tokenView{}, err
		}
	}
	return v, nil
}

// filterVisibleTokens 按用户可见网络过滤 enroll token（管理员见全部；普通
// 用户见其拥有或被加入的网络）。
func (a *authState) filterVisibleTokens(ctx context.Context, u store.User, toks []store.Token) ([]store.Token, error) {
	var (
		nets []store.Network
		err  error
	)
	if u.Role == store.UserRoleAdmin {
		nets, err = a.store.ListNetworks(ctx)
	} else {
		nets, err = a.store.ListNetworksForUser(ctx, u.ID)
	}
	if err != nil {
		return nil, err
	}
	allowed := make(map[uint64]bool, len(nets))
	for _, n := range nets {
		allowed[n.UID] = true
	}
	out := make([]store.Token, 0, len(toks))
	for _, t := range toks {
		if allowed[t.NetworkUID] {
			out = append(out, t)
		}
	}
	return out, nil
}

func storeErr(w http.ResponseWriter, log *slog.Logger, msg string, err error) {
	log.Error("httpapi "+msg, "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
