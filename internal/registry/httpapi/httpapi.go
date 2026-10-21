package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/internal/acl"
	"github.com/lanmusec/teleporter/internal/registry/store"
	"github.com/lanmusec/teleporter/internal/version"
	"github.com/lanmusec/teleporter/internal/vnet"
)

// Options 是管理 API 的构造参数。
type Options struct {
	Store           store.Store
	Log             *slog.Logger
	Auth            AuthConfig
	PeerID          string
	EnrollEndpoints []string
	// VnetSpace / VnetPlacementPrefix 用于新网络的独立 placement 自动分配与
	// 只读空闲视图（默认 10.240.0.0/12、/20）。
	VnetSpace           *vnet.Pool
	VnetPlacementPrefix int
}

var networkIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Handler 提供管理 API：用户/团队/认证、组网 CRUD、网络维度视图与准入管理
// （/v1/tokens、revoke、pending）、配置管理。归属不由网关自报：首次注册凭
// enroll token、此后凭 known_peers；虚拟段规划端点已随 vnet_space（每网络
// 独立命名空间）移除。除 GET /v1/healthz 与公开认证端点外，全部 /v1/* 均
// 要求会话：Cookie（账户/团队/审计）或 API Token Bearer（业务资源白名单），
// 并按 active_team + 团队角色强制隔离。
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

	space := opts.VnetSpace
	if space == nil {
		var err error
		space, err = vnet.ParsePool("10.240.0.0/12")
		if err != nil {
			return nil, err
		}
	}
	placementPrefix := opts.VnetPlacementPrefix
	if placementPrefix == 0 {
		placementPrefix = 20
	}
	spaceMask := vnet.MaskSize(space.CIDR())
	if placementPrefix < spaceMask || placementPrefix > 30 {
		return nil, fmt.Errorf("vnet_placement_prefix: must be in [%d, 30]", spaceMask)
	}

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
		writeJSON(w, http.StatusOK, map[string]any{
			"status":           "ok",
			"version":          version.Version,
			"revision":         rev,
			"peer_id":          opts.PeerID,
			"enroll_endpoints": enrollEndpoints,
		})
	})

	// —— 认证（公开 + 会话管理）——
	mux.HandleFunc("GET /v1/auth/methods", authState.handleMethods)
	mux.HandleFunc("POST /v1/auth/signup", authState.handleSignup)
	mux.HandleFunc("POST /v1/auth/verify-email", authState.handleVerifyEmail)
	mux.HandleFunc("POST /v1/auth/verify-email/resend", authState.handleResendVerification)
	mux.HandleFunc("POST /v1/auth/local/login", authState.handleLocalLogin)
	mux.HandleFunc("GET /v1/auth/oidc/start", authState.handleOIDCStart)
	mux.HandleFunc("GET /v1/auth/oidc/callback", authState.handleOIDCCallback)
	mux.HandleFunc("GET /v1/auth/oidc/link/start", authState.handleOIDCLinkStart)
	mux.HandleFunc("GET /v1/auth/me", authState.handleMe)
	mux.HandleFunc("POST /v1/auth/switch-team", authState.handleSwitchTeam)
	mux.HandleFunc("PUT /v1/auth/password", authState.handleChangePassword)
	mux.HandleFunc("POST /v1/auth/accept-invite", authState.handleAcceptInvite)
	mux.HandleFunc("POST /v1/logout", authState.handleLogout)

	registerTeamRoutes(mux, authState, log)
	registerInviteRoutes(mux, authState, log)
	registerAuditRoutes(mux, authState, log)
	registerAPITokenRoutes(mux, authState, log)
	registerTOTPRoutes(mux, authState, log)
	registerPasswordResetRoutes(mux, authState, log)
	registerPlatformRoutes(mux, authState, log)
	registerPeeringRoutes(mux, authState, log, space, placementPrefix)

	// —— 中继（列表全局只读；配置 saas 禁用）——
	mux.HandleFunc("GET /v1/relays", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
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
		if authState.mode == ModeSaaS {
			// saas 中继配置由平台 API/DB 管理（/v1/platform/relays/config），
			// 租户端点不暴露。
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		if _, ok := requireActiveRole(w, r, store.RoleAdmin); !ok {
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
		if authState.mode == ModeSaaS {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		si, ok := requireActiveRole(w, r, store.RoleAdmin)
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
		authState.audit(r, si.Session.ActiveTeamID, "relay.config", "relay-config", map[string]any{
			"region": rc.Region, "max_reservations": rc.MaxReservations,
			"circuit_duration_sec": rc.CircuitDurationSec, "circuit_data_bytes": rc.CircuitDataBytes,
		})
		log.Info("relay config updated",
			"user", userOf(r),
			"region", rc.Region, "max_reservations", rc.MaxReservations,
			"circuit_duration_sec", rc.CircuitDurationSec, "circuit_data_bytes", rc.CircuitDataBytes)
		writeJSON(w, http.StatusOK, map[string]any{"config": rc})
	})

	// —— 组网管理 ——

	mux.HandleFunc("GET /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleViewer)
		if !ok {
			return
		}
		teamID := si.Session.ActiveTeamID
		nets, err := s.ListNetworksByTeam(r.Context(), teamID)
		if err != nil {
			storeErr(w, log, "list networks", err)
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		allowed := make(map[uint64]bool, len(nets))
		for _, n := range nets {
			allowed[n.UID] = true
		}
		counts := make(map[uint64]int)
		for _, n := range nodes {
			if allowed[n.NetworkUID] {
				counts[n.NetworkUID]++
			}
		}
		type netView struct {
			store.Network
			Nodes int `json:"nodes"`
		}
		out := make([]netView, 0, len(nets))
		for _, n := range nets {
			out = append(out, netView{Network: n, Nodes: counts[n.UID]})
		}
		writeJSON(w, http.StatusOK, map[string]any{"networks": out})
	})

	mux.HandleFunc("POST /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleOperator)
		if !ok {
			return
		}
		var req struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			VnetPlacement string `json:"vnet_placement"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if !networkIDPattern.MatchString(req.ID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id: must match ^[a-z0-9][a-z0-9_-]{0,31}$"})
			return
		}
		teamID := si.Session.ActiveTeamID
		net := store.Network{ID: req.ID, Name: req.Name, TeamID: teamID, CreatedAt: time.Now().UTC()}
		explicitPlacement := strings.TrimSpace(req.VnetPlacement)
		if explicitPlacement != "" {
			c, err := validateNetworkPlacement(space, explicitPlacement)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vnet_placement", "message": err.Error()})
				return
			}
			net.VnetPlacement = c
		}
		var err error
		created := false
		// 自动 placement 在并发建网时可能撞上同一空闲块；重新计算并重试
		// （store 以全局 placement 唯一/不重叠作为 ErrExists 返回）。
		for attempt := 0; attempt < 5; attempt++ {
			if explicitPlacement == "" {
				c, serr := suggestNetworkPlacement(r.Context(), s, space, placementPrefix)
				if serr != nil {
					if !errors.Is(serr, errPlacementSpaceExhausted) {
						storeErr(w, log, "suggest vnet placement", serr)
						return
					}
					writeJSON(w, http.StatusConflict, map[string]string{
						"error":   "vnet_space_exhausted",
						"message": fmt.Sprintf("vnet_space %s 已无空闲 /%d placement；请扩展 vnet_space 或改用 legacy 网络", space.CIDR(), placementPrefix),
					})
					return
				}
				net.VnetPlacement = c
			}
			if authState.mode == ModeSaaS {
				err = s.CreateNetworkCapped(r.Context(), net, maxNetworksPerTeam)
			} else {
				err = s.CreateNetwork(r.Context(), net)
			}
			if err == nil {
				created = true
				break
			}
			if !errors.Is(err, store.ErrExists) {
				break
			}
			// 区分 slug 冲突与 placement 冲突：slug 已存在是确定性冲突。
			if _, gerr := s.GetNetworkByTeamAndID(r.Context(), teamID, req.ID); gerr == nil {
				break
			}
			if explicitPlacement != "" {
				break
			}
		}
		switch {
		case created:
			// 继续返回创建结果。
		case errors.Is(err, store.ErrExists):
			if _, gerr := s.GetNetworkByTeamAndID(r.Context(), teamID, req.ID); gerr == nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "network already exists"})
				return
			}
			if explicitPlacement != "" {
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "vnet_conflict",
					"message": fmt.Sprintf("vnet_placement %s 与现有网络重叠", net.VnetPlacement),
				})
				return
			}
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "vnet_conflict",
				"message": "placement 分配冲突，请重试",
			})
			return
		case errors.Is(err, store.ErrLimit):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "limit_exceeded",
				"message": "每个团队最多 10 个组网",
			})
			return
		case err != nil:
			storeErr(w, log, "create network", err)
			return
		default:
			// 5 次自动 placement 重试均冲突（极端并发）：提示重试。
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "vnet_conflict",
				"message": "placement 分配冲突，请重试",
			})
			return
		}
		saved, err := s.GetNetworkByTeamAndID(r.Context(), teamID, req.ID)
		if err != nil {
			storeErr(w, log, "load created network", err)
			return
		}
		authState.audit(r, teamID, "network.create", "network:"+saved.ID,
			map[string]any{"name": saved.Name, "network_uid": saved.UID})
		log.Info("network created", "user", userOf(r), "id", saved.ID, "name", saved.Name, "team_id", teamID)
		writeJSON(w, http.StatusOK, map[string]any{"network": saved})
	})

	mux.HandleFunc("DELETE /v1/networks/{network}", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleOperator)
		if !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		for _, n := range nodes {
			if n.NetworkUID == net.UID {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "network not empty: " + n.PeerID + " still registered"})
				return
			}
		}
		if err := s.DeleteNetwork(r.Context(), net.UID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
				return
			}
			storeErr(w, log, "delete network", err)
			return
		}
		authState.audit(r, si.Session.ActiveTeamID, "network.delete", "network:"+net.ID,
			map[string]any{"network_uid": net.UID})
		log.Info("network deleted", "user", userOf(r), "id", net.ID, "network_uid", net.UID)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": net.ID})
	})

	// —— 网络维度视图（一律嵌套 /v1/networks/{network}/…）——

	nodesHandler := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		type nodeView struct {
			store.Node
			ConfigRevision uint64 `json:"config_revision"`
		}
		out := make([]nodeView, 0, len(nodes))
		for _, n := range nodes {
			if n.NetworkUID != net.UID {
				continue
			}
			_, ovRev, err := s.GetNodeConfig(r.Context(), n.PeerID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				storeErr(w, log, "get node config", err)
				return
			}
			out = append(out, nodeView{Node: n, ConfigRevision: net.ConfigRevision + ovRev})
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
	}
	mux.HandleFunc("GET /v1/networks/{network}/nodes", nodesHandler)

	routesHandler := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		routes, err := s.Routes(r.Context())
		if err != nil {
			storeErr(w, log, "list routes", err)
			return
		}
		out := make([]store.Route, 0, len(routes))
		for _, rt := range routes {
			if rt.NetworkUID == net.UID {
				out = append(out, rt)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"routes": out})
	}
	mux.HandleFunc("GET /v1/networks/{network}/routes", routesHandler)

	aclListHandler := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		rules, err := s.ListACL(r.Context())
		if err != nil {
			storeErr(w, log, "list acl", err)
			return
		}
		out := make([]acl.Rule, 0, len(rules))
		for _, rule := range rules {
			if rule.NetworkUID == net.UID {
				out = append(out, rule)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": out})
	}
	mux.HandleFunc("GET /v1/networks/{network}/acl", aclListHandler)

	aclPutHandler := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleOperator); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		var rule acl.Rule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if rule.ID != 0 {
			existing, found := findRule(r.Context(), s, rule.ID)
			if !found || existing.NetworkUID != net.UID {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
				return
			}
		}
		rule.NetworkUID = net.UID
		if err := rule.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		saved, rev, err := s.PutACL(r.Context(), rule)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
			return
		}
		if err != nil {
			storeErr(w, log, "put acl", err)
			return
		}
		authState.audit(r, activeTeamID(r), "acl.put", fmt.Sprintf("acl:%d", saved.ID), map[string]any{
			"network": net.ID, "network_uid": net.UID,
			"source_vnet": saved.SourceVNet, "dest_vnet": saved.DestVNet,
			"protocol": saved.Protocol, "ports": saved.Ports, "revision": rev,
		})
		log.Info("acl rule saved", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "id", saved.ID, "source_vnet", saved.SourceVNet, "dest_vnet", saved.DestVNet, "protocol", saved.Protocol, "ports", saved.Ports, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rule": saved, "revision": rev})
	}
	mux.HandleFunc("POST /v1/networks/{network}/acl", aclPutHandler)

	aclDeleteHandler := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleOperator); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		existing, found := findRule(r.Context(), s, id)
		if !found || existing.NetworkUID != net.UID {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
			return
		}
		rev, err := s.DeleteACL(r.Context(), id)
		if err != nil {
			storeErr(w, log, "delete acl", err)
			return
		}
		authState.audit(r, activeTeamID(r), "acl.delete", fmt.Sprintf("acl:%d", id),
			map[string]any{"network": net.ID, "network_uid": net.UID, "revision": rev})
		log.Info("acl rule deleted", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "id", id, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "revision": rev})
	}
	mux.HandleFunc("DELETE /v1/networks/{network}/acl/{id}", aclDeleteHandler)

	// 互信便捷入口：一次调用生成两个方向的规则；支持通配符 "*"。
	aclTrustHandler := func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleOperator); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		var req struct {
			VnetA    string `json:"vnet_a"`
			VnetB    string `json:"vnet_b"`
			Protocol string `json:"protocol"`
			Ports    string `json:"ports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if req.Protocol == "" {
			req.Protocol = "any"
		}
		forward := acl.Rule{NetworkUID: net.UID, SourceVNet: req.VnetA, DestVNet: req.VnetB, Protocol: req.Protocol, Ports: req.Ports}
		if err := forward.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		rules := []acl.Rule{forward}
		if req.VnetA != req.VnetB {
			rules = append(rules, forward.Reversed())
		}
		var saved []acl.Rule
		var rev uint64
		for _, rule := range rules {
			s2, r2, err := s.PutACL(r.Context(), rule)
			if err != nil {
				storeErr(w, log, "put acl (trust)", err)
				return
			}
			saved = append(saved, s2)
			rev = r2
		}
		authState.audit(r, activeTeamID(r), "acl.trust", "network:"+net.ID, map[string]any{
			"network_uid": net.UID, "vnet_a": req.VnetA, "vnet_b": req.VnetB,
			"protocol": req.Protocol, "ports": req.Ports, "rules": len(saved),
		})
		log.Info("acl trust saved",
			"user", userOf(r),
			"network", net.ID, "network_uid", net.UID,
			"vnet_a", req.VnetA, "vnet_b", req.VnetB,
			"protocol", req.Protocol, "ports", req.Ports, "rules", len(saved), "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rules": saved, "revision": rev})
	}
	mux.HandleFunc("POST /v1/networks/{network}/acl/trust", aclTrustHandler)

	// —— 准入管理（enroll token 与吊销）——

	mux.HandleFunc("POST /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleOperator)
		if !ok {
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
		teamID := si.Session.ActiveTeamID
		net, err := lookupNetwork(r.Context(), s, teamID, req.Network)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
			return
		}
		if err != nil {
			storeErr(w, log, "get network", err)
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
		if authState.mode == ModeSaaS {
			err = s.CreateTokenCapped(r.Context(), teamID, tok, sum[:], maxTokensPerTeam)
		} else {
			err = s.CreateToken(r.Context(), tok, sum[:])
		}
		switch {
		case errors.Is(err, store.ErrLimit):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "limit_exceeded",
				"message": "每个团队最多 20 个 enroll token",
			})
			return
		case err != nil:
			storeErr(w, log, "create token", err)
			return
		}
		log.Info("enroll token created",
			"user", userOf(r),
			"id", tok.ID, "network", net.ID, "network_uid", net.UID,
			"uses", tok.UsesLeft, "expires_at", tok.ExpiresAt)
		// 明文仅此一次返回；视图含团队内网络 slug 与创建者信息（控制台契约）。
		view, err := authState.tokenView(r.Context(), tok)
		if err != nil {
			storeErr(w, log, "token view", err)
			return
		}
		authState.audit(r, teamID, "enroll_token.create", "token:"+tok.ID,
			map[string]any{"network": net.ID, "uses": tok.UsesLeft, "expires_at": tok.ExpiresAt})
		writeJSON(w, http.StatusOK, map[string]any{"token": view, "plaintext": plaintext})
	})

	mux.HandleFunc("GET /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleViewer)
		if !ok {
			return
		}
		toks, err := s.ListTokens(r.Context())
		if err != nil {
			storeErr(w, log, "list tokens", err)
			return
		}
		toks, err = filterTokensByTeam(r.Context(), s, si.Session.ActiveTeamID, toks)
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
		si, ok := requireActiveRole(w, r, store.RoleOperator)
		if !ok {
			return
		}
		id := r.PathValue("id")
		if _, err := tokenInTeam(r.Context(), s, si.Session.ActiveTeamID, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
				return
			}
			storeErr(w, log, "load token", err)
			return
		}
		if err := s.DeleteToken(r.Context(), id); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
			return
		} else if err != nil {
			storeErr(w, log, "delete token", err)
			return
		}
		authState.audit(r, si.Session.ActiveTeamID, "enroll_token.delete", "token:"+id, nil)
		log.Info("enroll token revoked", "user", userOf(r), "id", id)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
	})

	// 吊销：删 known_peers + 节点记录（再入网须新 token）
	mux.HandleFunc("POST /v1/networks/{network}/nodes/{peer}/revoke", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleOperator); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		peerID := r.PathValue("peer")
		node, nodeErr := s.GetNode(r.Context(), peerID)
		if nodeErr != nil && !errors.Is(nodeErr, store.ErrNotFound) {
			storeErr(w, log, "get node", nodeErr)
			return
		}
		known, knownErr := s.GetKnownPeer(r.Context(), peerID)
		if knownErr != nil && !errors.Is(knownErr, store.ErrNotFound) {
			storeErr(w, log, "get known peer", knownErr)
			return
		}
		inNode := nodeErr == nil && node.NetworkUID == net.UID
		inKnown := knownErr == nil && known.NetworkUID == net.UID
		if !inNode && !inKnown {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "peer not found in network"})
			return
		}
		if inNode {
			if err := s.DeleteNode(r.Context(), peerID); err != nil && !errors.Is(err, store.ErrNotFound) {
				storeErr(w, log, "delete node", err)
				return
			}
		}
		if inKnown {
			if err := s.DeleteKnownPeer(r.Context(), peerID); err != nil && !errors.Is(err, store.ErrNotFound) {
				storeErr(w, log, "delete known peer", err)
				return
			}
		}
		// 节点配置随吊销清除（C2）
		if err := s.DeleteNodeConfig(r.Context(), peerID); err != nil && !errors.Is(err, store.ErrNotFound) {
			storeErr(w, log, "delete node config", err)
			return
		}
		authState.audit(r, activeTeamID(r), "node.revoke", "peer:"+peerID,
			map[string]any{"network": net.ID, "network_uid": net.UID, "node": inNode, "known_peer": inKnown})
		log.Info("peer revoked", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "peer", peerID, "node", inNode, "known", inKnown)
		writeJSON(w, http.StatusOK, map[string]any{"revoked": peerID})
	})

	// 待上线节点：known_peers 有、节点记录无（已入网但未注册/租约已过期）
	mux.HandleFunc("GET /v1/networks/{network}/pending", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		known, err := s.ListKnownPeers(r.Context())
		if err != nil {
			storeErr(w, log, "list known peers", err)
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		registered := make(map[string]bool, len(nodes))
		for _, n := range nodes {
			if n.NetworkUID == net.UID {
				registered[n.PeerID] = true
			}
		}
		out := make([]store.KnownPeer, 0)
		for _, k := range known {
			if k.NetworkUID == net.UID && !registered[k.PeerID] {
				out = append(out, k)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"pending": out})
	})

	// —— 配置管理（C2：网络默认 ⊕ 节点覆盖；中继全局配置）——

	mux.HandleFunc("GET /v1/networks/{network}/config", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": net.DefaultConfig, "config_revision": net.ConfigRevision})
	})

	mux.HandleFunc("PUT /v1/networks/{network}/config", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleAdmin); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		var cfg store.NodeConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := validateNodeConfig(cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		rev, err := s.UpdateNetworkConfig(r.Context(), net.UID, cfg)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
			return
		}
		if err != nil {
			storeErr(w, log, "update network config", err)
			return
		}
		authState.audit(r, activeTeamID(r), "network.config", "network:"+net.ID,
			map[string]any{"network_uid": net.UID, "config_revision": rev})
		log.Info("network config updated",
			"user", userOf(r),
			"network", net.ID, "network_uid", net.UID, "config_revision", rev,
			"renew_interval_sec", cfg.RenewIntervalSec, "tun_mtu", cfg.TunMTU,
			"mss_clamp", cfg.MSSClamp, "datapath_enabled", cfg.DatapathEnabled)
		writeJSON(w, http.StatusOK, map[string]any{"config": cfg, "config_revision": rev})
	})

	mux.HandleFunc("GET /v1/networks/{network}/nodes/{peer}/config", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		peerID := r.PathValue("peer")
		if !peerInNetwork(w, r, s, net, peerID) {
			return
		}
		ov, ovRev, err := s.GetNodeConfig(r.Context(), peerID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			storeErr(w, log, "get node config", err)
			return
		}
		var recordSubnets []string
		if node, nerr := s.GetNode(r.Context(), peerID); nerr == nil && node.NetworkUID == net.UID {
			recordSubnets = node.ReachableSubnets
		}
		eff := store.MergeNodeConfig(net.DefaultConfig, ov, recordSubnets)
		writeJSON(w, http.StatusOK, map[string]any{
			"effective":       eff,
			"override":        ov,
			"config_revision": net.ConfigRevision + ovRev,
		})
	})

	mux.HandleFunc("PUT /v1/networks/{network}/nodes/{peer}/config", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleOperator); !ok {
			return
		}
		net, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		peerID := r.PathValue("peer")
		if !peerInNetwork(w, r, s, net, peerID) {
			return
		}
		var ov store.NodeConfigOverride
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&ov); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := validateNodeConfigOverride(ov); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		rev, err := s.PutNodeConfig(r.Context(), peerID, net.UID, ov)
		if err != nil {
			storeErr(w, log, "put node config", err)
			return
		}
		authState.audit(r, activeTeamID(r), "node.config", "peer:"+peerID,
			map[string]any{"network": net.ID, "network_uid": net.UID, "config_revision": rev})
		log.Info("node config updated", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "peer", peerID, "config_revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"override": ov, "config_revision": rev})
	})

	return authState.wrap(mux), nil
}

// peerInNetwork 校验 peer 属于该网络（节点记录或 known_peers 任一命中）；否则 404。
func peerInNetwork(w http.ResponseWriter, r *http.Request, s store.Store, net store.Network, peerID string) bool {
	node, err := s.GetNode(r.Context(), peerID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
		return false
	}
	if err == nil && node.NetworkUID == net.UID {
		return true
	}
	known, err := s.GetKnownPeer(r.Context(), peerID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
		return false
	}
	if err == nil && known.NetworkUID == net.UID {
		return true
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "peer not found in network"})
	return false
}

func validateNodeConfig(c store.NodeConfig) error {
	if c.RenewIntervalSec == 0 || c.RenewIntervalSec > 3600 {
		return errors.New("renew_interval_sec: must be in [1, 3600]")
	}
	if c.TunMTU < 576 || c.TunMTU > 9000 {
		return errors.New("tun_mtu: must be in [576, 9000]")
	}
	if c.MaxReservations == 0 {
		return errors.New("max_reservations: must be positive")
	}
	if c.CircuitDurationSec == 0 {
		return errors.New("circuit_duration_sec: must be positive")
	}
	if c.CircuitDataBytes == 0 {
		return errors.New("circuit_data_bytes: must be positive")
	}
	return validateSubnets(c.ReachableSubnets)
}

func validateNodeConfigOverride(ov store.NodeConfigOverride) error {
	if err := validateSubnets(ov.ReachableSubnets); err != nil {
		return err
	}
	if ov.RenewIntervalSec != nil && (*ov.RenewIntervalSec == 0 || *ov.RenewIntervalSec > 3600) {
		return errors.New("renew_interval_sec: must be in [1, 3600]")
	}
	if ov.TunMTU != nil && (*ov.TunMTU < 576 || *ov.TunMTU > 9000) {
		return errors.New("tun_mtu: must be in [576, 9000]")
	}
	if ov.MaxReservations != nil && *ov.MaxReservations == 0 {
		return errors.New("max_reservations: must be positive")
	}
	if ov.CircuitDurationSec != nil && *ov.CircuitDurationSec == 0 {
		return errors.New("circuit_duration_sec: must be positive")
	}
	if ov.CircuitDataBytes != nil && *ov.CircuitDataBytes == 0 {
		return errors.New("circuit_data_bytes: must be positive")
	}
	return nil
}

func validateSubnets(list []string) error {
	for _, sstr := range list {
		if _, _, err := net.ParseCIDR(sstr); err != nil {
			return fmt.Errorf("reachable_subnets: invalid CIDR %q", sstr)
		}
	}
	return nil
}

func validateRelayConfig(rc store.RelayConfig) error {
	if rc.Region == "" {
		return errors.New("region: required")
	}
	if rc.MaxReservations == 0 {
		return errors.New("max_reservations: must be positive")
	}
	if rc.CircuitDurationSec == 0 {
		return errors.New("circuit_duration_sec: must be positive")
	}
	if rc.CircuitDataBytes == 0 {
		return errors.New("circuit_data_bytes: must be positive")
	}
	return nil
}

// newEnrollToken 生成明文入网令牌（ol-enr- 前缀 + 48 hex 字符，192 bit 熵）。
func newEnrollToken() (string, error) {
	s, err := newRandomHex(24)
	if err != nil {
		return "", err
	}
	return "ol-enr-" + s, nil
}

func newRandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// resolveNetwork 取嵌套路径的组网（按 active_team + slug 定位，禁止全局解析）。
func resolveNetwork(w http.ResponseWriter, r *http.Request, s store.Store) (store.Network, bool) {
	net, err := lookupNetwork(r.Context(), s, activeTeamID(r), r.PathValue("network"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
		} else {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
		}
		return store.Network{}, false
	}
	return net, true
}

// lookupNetwork 严格按（团队, slug）解析网络；跨团队/不存在一律 ErrNotFound。
func lookupNetwork(ctx context.Context, s store.Store, teamID uint64, slug string) (store.Network, error) {
	if teamID == 0 {
		return store.Network{}, store.ErrNotFound
	}
	return s.GetNetworkByTeamAndID(ctx, teamID, slug)
}

// tokenView 是 enroll token 的 API 视图：在 store.Token 之上补充团队内网络
// slug（控制台以 network 字段定位）与创建者用户名。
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
		// 孤儿令牌（迁移前旧数据）仍可列出，只是没有 slug。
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

// filterTokensByTeam 按团队网络集合过滤 enroll token（团队作用域列表视图）。
func filterTokensByTeam(ctx context.Context, s store.Store, teamID uint64, toks []store.Token) ([]store.Token, error) {
	nets, err := s.ListNetworksByTeam(ctx, teamID)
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

// tokenInTeam 校验 token 属于该团队的网络；否则 ErrNotFound（跨团队 404）。
func tokenInTeam(ctx context.Context, s store.Store, teamID uint64, id string) (store.Token, error) {
	toks, err := s.ListTokens(ctx)
	if err != nil {
		return store.Token{}, err
	}
	for _, t := range toks {
		if t.ID != id {
			continue
		}
		net, err := s.GetNetworkByUID(ctx, t.NetworkUID)
		if errors.Is(err, store.ErrNotFound) {
			return store.Token{}, store.ErrNotFound
		}
		if err != nil {
			return store.Token{}, err
		}
		if net.TeamID != teamID {
			return store.Token{}, store.ErrNotFound
		}
		return t, nil
	}
	return store.Token{}, store.ErrNotFound
}

func findRule(ctx context.Context, s store.Store, id uint64) (acl.Rule, bool) {
	rules, err := s.ListACL(ctx)
	if err != nil {
		return acl.Rule{}, false
	}
	for _, r := range rules {
		if r.ID == id {
			return r, true
		}
	}
	return acl.Rule{}, false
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
