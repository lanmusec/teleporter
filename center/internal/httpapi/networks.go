package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/shared/acl"
)

// 网络访问级别：系统管理员 > 网络所有者 > 只读成员。非成员不可见（404）。
const (
	networkAccessAdmin  = "admin"
	networkAccessOwner  = "owner"
	networkAccessMember = "member"
)

var networkIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// accessForNetwork 计算用户对网络的访问级别；非成员返回 ErrNotFound。
func (a *authState) accessForNetwork(ctx context.Context, net store.Network, u store.User) (string, error) {
	if u.Role == store.UserRoleAdmin {
		return networkAccessAdmin, nil
	}
	if net.OwnerUserID == u.ID {
		return networkAccessOwner, nil
	}
	if _, err := a.store.GetNetworkMember(ctx, net.UID, u.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", store.ErrNotFound
		}
		return "", err
	}
	return networkAccessMember, nil
}

// resolveNetworkAccess 按全局 slug 解析网络并计算访问级别。网络不存在或用户
// 非成员一律 404（不泄露存在性）；其它存储故障 500。
func (a *authState) resolveNetworkAccess(w http.ResponseWriter, r *http.Request, slug string) (store.Network, string, bool) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return store.Network{}, "", false
	}
	net, err := a.store.GetNetworkByID(r.Context(), slug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		} else {
			storeErr(w, a.log, "get network", err)
		}
		return store.Network{}, "", false
	}
	access, err := a.accessForNetwork(r.Context(), net, si.User)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		} else {
			storeErr(w, a.log, "network access", err)
		}
		return store.Network{}, "", false
	}
	return net, access, true
}

// requireNetworkRead 允许管理员/owner/只读成员。
func (a *authState) requireNetworkRead(w http.ResponseWriter, r *http.Request) (store.Network, string, bool) {
	return a.resolveNetworkAccess(w, r, r.PathValue("network"))
}

// requireNetworkWrite 允许管理员/owner；只读成员 403；非成员 404。
func (a *authState) requireNetworkWrite(w http.ResponseWriter, r *http.Request) (store.Network, string, bool) {
	net, access, ok := a.resolveNetworkAccess(w, r, r.PathValue("network"))
	if !ok {
		return store.Network{}, "", false
	}
	if access == networkAccessMember {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return store.Network{}, "", false
	}
	return net, access, true
}

func canWriteAccess(access string) bool {
	return access == networkAccessAdmin || access == networkAccessOwner
}

// networkView 是网络列表/详情视图：在 store.Network 上补充节点数、所有者
// 用户名与当前用户访问级别。
type networkView struct {
	store.Network
	Nodes         int    `json:"nodes"`
	OwnerUsername string `json:"owner_username,omitempty"`
	Access        string `json:"access"`
}

func (a *authState) networkViewFor(ctx context.Context, net store.Network, access string, ownerNames map[uint64]string, counts map[uint64]int) networkView {
	name := ownerNames[net.OwnerUserID]
	if name == "" {
		if u, err := a.store.GetUserByID(ctx, net.OwnerUserID); err == nil {
			name = u.Username
		}
	}
	return networkView{
		Network:       net,
		Nodes:         counts[net.UID],
		OwnerUsername: name,
		Access:        access,
	}
}

func registerNetworkRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		var (
			nets []store.Network
			err  error
		)
		if si.User.Role == store.UserRoleAdmin {
			nets, err = s.ListNetworks(r.Context())
		} else {
			nets, err = s.ListNetworksForUser(r.Context(), si.User.ID)
		}
		if err != nil {
			storeErr(w, log, "list networks", err)
			return
		}
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		counts := make(map[uint64]int)
		for _, n := range nodes {
			counts[n.NetworkUID]++
		}
		ownerNames := make(map[uint64]string)
		if users, err := s.ListUsers(r.Context()); err == nil {
			for _, u := range users {
				ownerNames[u.ID] = u.Username
			}
		}
		out := make([]networkView, 0, len(nets))
		for _, n := range nets {
			access, err := a.accessForNetwork(r.Context(), n, si.User)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				storeErr(w, log, "network access", err)
				return
			}
			out = append(out, a.networkViewFor(r.Context(), n, access, ownerNames, counts))
		}
		writeJSON(w, http.StatusOK, map[string]any{"networks": out})
	})

	mux.HandleFunc("POST /v1/networks", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		var req struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if !networkIDPattern.MatchString(req.ID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id: must match ^[a-z0-9][a-z0-9_-]{0,31}$"})
			return
		}
		net := store.Network{
			ID:          req.ID,
			Name:        req.Name,
			OwnerUserID: si.User.ID,
			CreatedAt:   time.Now().UTC(),
		}
		switch err := s.CreateNetwork(r.Context(), net); {
		case err == nil:
		case errors.Is(err, store.ErrExists):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "network_exists", "message": "network already exists"})
			return
		case errors.Is(err, store.ErrInvalidArgument):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_network"})
			return
		default:
			storeErr(w, log, "create network", err)
			return
		}
		saved, err := s.GetNetworkByID(r.Context(), req.ID)
		if err != nil {
			storeErr(w, log, "load created network", err)
			return
		}
		access, _ := a.accessForNetwork(r.Context(), saved, si.User)
		view := a.networkViewFor(r.Context(), saved, access, nil, nil)
		a.audit(r, "network.create", "network:"+saved.ID,
			map[string]any{"name": saved.Name, "network_uid": saved.UID})
		log.Info("network created", "user", userOf(r), "id", saved.ID, "name", saved.Name, "owner_user_id", saved.OwnerUserID)
		writeJSON(w, http.StatusOK, map[string]any{"network": view})
	})

	mux.HandleFunc("GET /v1/networks/{network}", func(w http.ResponseWriter, r *http.Request) {
		net, access, ok := a.requireNetworkRead(w, r)
		if !ok {
			return
		}
		counts := make(map[uint64]int)
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			storeErr(w, log, "list nodes", err)
			return
		}
		for _, n := range nodes {
			if n.NetworkUID == net.UID {
				counts[net.UID]++
			}
		}
		view := a.networkViewFor(r.Context(), net, access, nil, counts)
		writeJSON(w, http.StatusOK, map[string]any{"network": view, "access": access})
	})

	mux.HandleFunc("DELETE /v1/networks/{network}", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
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
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			}
			storeErr(w, log, "delete network", err)
			return
		}
		a.audit(r, "network.delete", "network:"+net.ID,
			map[string]any{"network_uid": net.UID})
		log.Info("network deleted", "user", userOf(r), "id", net.ID, "network_uid", net.UID)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": net.ID})
	})

	// —— 网络维度视图（读：member；写：owner/admin）——

	mux.HandleFunc("GET /v1/networks/{network}/nodes", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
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
	})

	mux.HandleFunc("GET /v1/networks/{network}/routes", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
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
	})

	mux.HandleFunc("GET /v1/networks/{network}/acl", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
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
	})

	mux.HandleFunc("POST /v1/networks/{network}/acl", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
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
		a.audit(r, "acl.put", fmt.Sprintf("acl:%d", saved.ID), map[string]any{
			"network": net.ID, "network_uid": net.UID,
			"source_vnet": saved.SourceVNet, "dest_vnet": saved.DestVNet,
			"protocol": saved.Protocol, "ports": saved.Ports, "revision": rev,
		})
		log.Info("acl rule saved", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "id", saved.ID, "source_vnet", saved.SourceVNet, "dest_vnet", saved.DestVNet, "protocol", saved.Protocol, "ports", saved.Ports, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rule": saved, "revision": rev})
	})

	mux.HandleFunc("DELETE /v1/networks/{network}/acl/{id}", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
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
		a.audit(r, "acl.delete", fmt.Sprintf("acl:%d", id),
			map[string]any{"network": net.ID, "network_uid": net.UID, "revision": rev})
		log.Info("acl rule deleted", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "id", id, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "revision": rev})
	})

	// 互信便捷入口：一次调用生成两个方向的规则；支持通配符 "*"。
	mux.HandleFunc("POST /v1/networks/{network}/acl/trust", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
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
		a.audit(r, "acl.trust", "network:"+net.ID, map[string]any{
			"network_uid": net.UID, "vnet_a": req.VnetA, "vnet_b": req.VnetB,
			"protocol": req.Protocol, "ports": req.Ports, "rules": len(saved),
		})
		log.Info("acl trust saved",
			"user", userOf(r),
			"network", net.ID, "network_uid", net.UID,
			"vnet_a", req.VnetA, "vnet_b", req.VnetB,
			"protocol", req.Protocol, "ports", req.Ports, "rules", len(saved), "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rules": saved, "revision": rev})
	})

	// 吊销：删 known_peers + 节点记录（再入网须新 token）。
	mux.HandleFunc("POST /v1/networks/{network}/nodes/{peer}/revoke", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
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
		if err := s.DeleteNodeConfig(r.Context(), peerID); err != nil && !errors.Is(err, store.ErrNotFound) {
			storeErr(w, log, "delete node config", err)
			return
		}
		a.audit(r, "node.revoke", "peer:"+peerID,
			map[string]any{"network": net.ID, "network_uid": net.UID, "node": inNode, "known_peer": inKnown})
		log.Info("peer revoked", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "peer", peerID, "node", inNode, "known", inKnown)
		writeJSON(w, http.StatusOK, map[string]any{"revoked": peerID})
	})

	// 待上线节点：known_peers 有、节点记录无（已入网但未注册/租约已过期）。
	mux.HandleFunc("GET /v1/networks/{network}/pending", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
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

	// —— 配置管理（网络默认 ⊕ 节点覆盖）——

	mux.HandleFunc("GET /v1/networks/{network}/config", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": net.DefaultConfig, "config_revision": net.ConfigRevision})
	})

	mux.HandleFunc("PUT /v1/networks/{network}/config", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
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
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		if err != nil {
			storeErr(w, log, "update network config", err)
			return
		}
		a.audit(r, "network.config", "network:"+net.ID,
			map[string]any{"network_uid": net.UID, "config_revision": rev})
		log.Info("network config updated",
			"user", userOf(r),
			"network", net.ID, "network_uid", net.UID, "config_revision", rev,
			"renew_interval_sec", cfg.RenewIntervalSec, "tun_mtu", cfg.TunMTU,
			"mss_clamp", cfg.MSSClamp, "datapath_enabled", cfg.DatapathEnabled)
		writeJSON(w, http.StatusOK, map[string]any{"config": cfg, "config_revision": rev})
	})

	mux.HandleFunc("GET /v1/networks/{network}/nodes/{peer}/config", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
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
		net, _, ok := a.requireNetworkWrite(w, r)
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
		a.audit(r, "node.config", "peer:"+peerID,
			map[string]any{"network": net.ID, "network_uid": net.UID, "config_revision": rev})
		log.Info("node config updated", "user", userOf(r), "network", net.ID, "network_uid", net.UID, "peer", peerID, "config_revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"override": ov, "config_revision": rev})
	})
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
