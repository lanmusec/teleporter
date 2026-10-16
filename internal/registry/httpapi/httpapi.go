package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/njarr/overlink/internal/acl"
	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/version"
)

var networkIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Handler 提供管理 API：组网 CRUD（/v1/networks）、网络维度视图
// （/v1/networks/{network}/nodes|routes|acl）与准入管理（/v1/tokens、revoke、
// pending），以及登录/登出。归属不由网关自报：首次注册凭 enroll token、
// 此后凭 known_peers；无前缀旧端点与 default 兜底已移除。
// 认证开启时保护全部 /v1/*（仅 GET /v1/healthz 与 POST /v1/login 豁免）。
func Handler(s store.Store, log *slog.Logger, auth AuthConfig) (http.Handler, error) {
	authState, err := newAuthState(auth, log)
	if err != nil {
		return nil, err
	}
	if !authState.enabled {
		log.Warn("admin auth DISABLED: configure admin_password_hash to enable; keep http_listen on loopback")
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		rev, err := s.Revision(r.Context())
		if err != nil {
			storeErr(w, log, "healthz revision", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": version.Version, "revision": rev})
	})

	mux.HandleFunc("POST /v1/login", authState.handleLogin)
	mux.HandleFunc("POST /v1/logout", authState.handleLogout)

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

	// —— 组网管理 ——

	mux.HandleFunc("GET /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		nets, err := s.ListNetworks(r.Context())
		if err != nil {
			storeErr(w, log, "list networks", err)
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		counts := make(map[string]int)
		for _, n := range nodes {
			counts[n.Network]++
		}
		type netView struct {
			store.Network
			Nodes int `json:"nodes"`
		}
		out := make([]netView, 0, len(nets))
		for _, n := range nets {
			out = append(out, netView{Network: n, Nodes: counts[n.ID]})
		}
		writeJSON(w, http.StatusOK, map[string]any{"networks": out})
	})

	mux.HandleFunc("POST /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if !networkIDPattern.MatchString(req.ID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id: must match ^[a-z0-9][a-z0-9_-]{0,31}$"})
			return
		}
		net := store.Network{ID: req.ID, Name: req.Name, CreatedAt: time.Now().UTC()}
		err := s.CreateNetwork(r.Context(), net)
		if errors.Is(err, store.ErrExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "network already exists"})
			return
		}
		if err != nil {
			storeErr(w, log, "create network", err)
			return
		}
		log.Info("network created", "id", net.ID, "name", net.Name)
		writeJSON(w, http.StatusOK, map[string]any{"network": net})
	})

	mux.HandleFunc("DELETE /v1/networks/{network}", func(w http.ResponseWriter, r *http.Request) {
		network := r.PathValue("network")
		if _, err := s.GetNetwork(r.Context(), network); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
			return
		} else if err != nil {
			storeErr(w, log, "get network", err)
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		for _, n := range nodes {
			if n.Network == network {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "network not empty: " + n.PeerID + " still registered"})
				return
			}
		}
		if err := s.DeleteNetwork(r.Context(), network); err != nil {
			storeErr(w, log, "delete network", err)
			return
		}
		log.Info("network deleted", "id", network)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": network})
	})

	// —— 网络维度视图（一律嵌套 /v1/networks/{network}/…）——

	nodesHandler := func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		out := make([]store.Node, 0, len(nodes))
		for _, n := range nodes {
			if n.Network == network {
				out = append(out, n)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
	}
	mux.HandleFunc("GET /v1/networks/{network}/nodes", nodesHandler)

	routesHandler := func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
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
			if rt.Network == network {
				out = append(out, rt)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"routes": out})
	}
	mux.HandleFunc("GET /v1/networks/{network}/routes", routesHandler)

	aclListHandler := func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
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
			if rule.Network == network {
				out = append(out, rule)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": out})
	}
	mux.HandleFunc("GET /v1/networks/{network}/acl", aclListHandler)

	aclPutHandler := func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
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
			if !found || existing.Network != network {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
				return
			}
		}
		rule.Network = network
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
		log.Info("acl rule saved", "network", network, "id", saved.ID, "source_vnet", saved.SourceVNet, "dest_vnet", saved.DestVNet, "protocol", saved.Protocol, "ports", saved.Ports, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rule": saved, "revision": rev})
	}
	mux.HandleFunc("POST /v1/networks/{network}/acl", aclPutHandler)

	aclDeleteHandler := func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		existing, found := findRule(r.Context(), s, id)
		if !found || existing.Network != network {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
			return
		}
		rev, err := s.DeleteACL(r.Context(), id)
		if err != nil {
			storeErr(w, log, "delete acl", err)
			return
		}
		log.Info("acl rule deleted", "network", network, "id", id, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "revision": rev})
	}
	mux.HandleFunc("DELETE /v1/networks/{network}/acl/{id}", aclDeleteHandler)

	// 互信便捷入口：一次调用生成两个方向的规则；支持通配符 "*"。
	aclTrustHandler := func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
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
		forward := acl.Rule{Network: network, SourceVNet: req.VnetA, DestVNet: req.VnetB, Protocol: req.Protocol, Ports: req.Ports}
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
		log.Info("acl trust saved",
			"network", network,
			"vnet_a", req.VnetA, "vnet_b", req.VnetB,
			"protocol", req.Protocol, "ports", req.Ports, "rules", len(saved), "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rules": saved, "revision": rev})
	}
	mux.HandleFunc("POST /v1/networks/{network}/acl/trust", aclTrustHandler)

	// —— 准入管理（enroll token 与吊销）——

	mux.HandleFunc("POST /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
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
		if _, err := s.GetNetwork(r.Context(), req.Network); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
			return
		} else if err != nil {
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
			ID:        idBytes,
			Network:   req.Network,
			ExpiresAt: time.Now().Add(time.Duration(req.TTLSec) * time.Second).UTC(),
			UsesLeft:  req.Uses,
			CreatedAt: time.Now().UTC(),
		}
		if err := s.CreateToken(r.Context(), tok, sum[:]); err != nil {
			storeErr(w, log, "create token", err)
			return
		}
		log.Info("enroll token created",
			"id", tok.ID, "network", tok.Network,
			"uses", tok.UsesLeft, "expires_at", tok.ExpiresAt)
		// 明文仅此一次返回
		writeJSON(w, http.StatusOK, map[string]any{"token": tok, "plaintext": plaintext})
	})

	mux.HandleFunc("GET /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		toks, err := s.ListTokens(r.Context())
		if err != nil {
			storeErr(w, log, "list tokens", err)
			return
		}
		if toks == nil {
			toks = []store.Token{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"tokens": toks})
	})

	mux.HandleFunc("DELETE /v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteToken(r.Context(), id); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
			return
		} else if err != nil {
			storeErr(w, log, "delete token", err)
			return
		}
		log.Info("enroll token revoked", "id", id)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
	})

	// 吊销：删 known_peers + 节点记录（再入网须新 token）
	mux.HandleFunc("POST /v1/networks/{network}/nodes/{peer}/revoke", func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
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
		inNode := nodeErr == nil && node.Network == network
		inKnown := knownErr == nil && known.Network == network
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
		log.Info("peer revoked", "network", network, "peer", peerID, "node", inNode, "known", inKnown)
		writeJSON(w, http.StatusOK, map[string]any{"revoked": peerID})
	})

	// 待上线节点：known_peers 有、节点记录无（已入网但未注册/租约已过期）
	mux.HandleFunc("GET /v1/networks/{network}/pending", func(w http.ResponseWriter, r *http.Request) {
		network, ok := resolveNetwork(w, r, s)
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
			if n.Network == network {
				registered[n.PeerID] = true
			}
		}
		out := make([]store.KnownPeer, 0)
		for _, k := range known {
			if k.Network == network && !registered[k.PeerID] {
				out = append(out, k)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"pending": out})
	})

	return authState.wrap(mux), nil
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

// resolveNetwork 取嵌套路径的组网并校验存在（旧无前缀端点与 default 兜底已移除）。
func resolveNetwork(w http.ResponseWriter, r *http.Request, s store.Store) (string, bool) {
	network := r.PathValue("network")
	if _, err := s.GetNetwork(r.Context(), network); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
		} else {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
		}
		return "", false
	}
	return network, true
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
