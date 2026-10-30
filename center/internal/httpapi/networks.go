package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// Network access levels: system administrator > network owner > read-only member. Non-members cannot see it (404).
const (
	networkAccessAdmin  = "admin"
	networkAccessOwner  = "owner"
	networkAccessMember = "member"
)

var networkIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// accessForNetwork computes the user's access level for the network; non-members get ErrNotFound.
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

// resolveNetworkAccess resolves the network by global slug and computes the
// access level. A missing network or non-member user always gets 404 (without
// leaking existence); other storage failures get 500.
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

// requireNetworkRead allows administrators/owners/read-only members.
func (a *authState) requireNetworkRead(w http.ResponseWriter, r *http.Request) (store.Network, string, bool) {
	return a.resolveNetworkAccess(w, r, r.PathValue("network"))
}

// requireNetworkWrite allows administrators/owners; read-only members get 403; non-members get 404.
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

// networkView is the network list/detail view: store.Network plus node count,
// owner username, and the current user's access level.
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

func registerNetworkRoutes(mux *http.ServeMux, a *authState, membership OverlayMembership, inspector OverlayInspector, log *slog.Logger) {
	s := a.store
	registerNetworkOverlayRoute(mux, a, inspector, log)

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
		overlayClients := 0
		overlayGateway := false
		var overlayRevision uint64
		if membership != nil {
			overlayClients, overlayGateway, overlayRevision = membership.RemoveNetwork(net.UID)
		}
		a.audit(r, "network.delete", "network:"+net.ID,
			map[string]any{
				"network_uid": net.UID, "overlay_clients": overlayClients,
				"overlay_gateway": overlayGateway, "overlay_revision": overlayRevision,
			})
		log.Info("network deleted",
			"user", userOf(r), "id", net.ID, "network_uid", net.UID,
			"overlay_clients", overlayClients, "overlay_gateway", overlayGateway,
			"overlay_revision", overlayRevision)
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":          net.ID,
			"overlay_clients":  overlayClients,
			"overlay_gateway":  overlayGateway,
			"overlay_revision": overlayRevision,
		})
	})

	// —— Network-scoped views (read: member; write: owner/admin) ——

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
		names, err := gatewayDisplayNames(r.Context(), s, net.UID)
		if err != nil {
			storeErr(w, log, "load gateway display names", err)
			return
		}
		out := make([]nodeView, 0, len(nodes))
		for _, n := range nodes {
			if n.NetworkUID == net.UID {
				out = append(out, nodeView{Node: n, DisplayName: names[n.PeerID]})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
	})

	// Revoke: delete the known_peers entry and the node record (re-enrollment requires a new token).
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
		overlayGateway := false
		if membership != nil {
			overlayGateway = membership.RemoveGateway(net.UID, peerID)
		}
		a.audit(r, "node.revoke", "peer:"+peerID,
			map[string]any{
				"network": net.ID, "network_uid": net.UID, "node": inNode,
				"known_peer": inKnown, "overlay_gateway": overlayGateway,
			})
		log.Info("peer revoked",
			"user", userOf(r), "network", net.ID, "network_uid", net.UID,
			"peer", peerID, "node", inNode, "known", inKnown,
			"overlay_gateway", overlayGateway)
		writeJSON(w, http.StatusOK, map[string]any{
			"revoked": peerID, "overlay_gateway": overlayGateway,
		})
	})

	// Pending nodes: present in known_peers but with no node record (enrolled but not registered/lease expired).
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

}
