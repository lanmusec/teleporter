package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lanmusec/teleporter/center/internal/overlayapi"
)

// registerNetworkAccessGrantRoutes manages per-network LAN access grants. A
// grant maps one real /32 to a derived virtual /32, is owned by one
// gateway/site, and carries the users allowed to reach it. The controller
// compiles these grants into center-signed session authorizations before every
// gateway sync; the gateway enforces them in user space.
func registerNetworkAccessGrantRoutes(mux *http.ServeMux, a *authState, mgr OverlayAccessGrantManager, log *slog.Logger) {
	if mgr == nil {
		return
	}

	mux.HandleFunc("GET /v1/networks/{network}/access-grants", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
		if !ok {
			return
		}
		grants, revision := mgr.ListNetworkAccessGrants(net.UID)
		if grants == nil {
			grants = []overlayapi.AccessGrantView{}
		}
		if names, nameErr := gatewayDisplayNames(r.Context(), a.store, net.UID); nameErr != nil {
			log.Warn("load gateway display names", "network", net.ID, "err", nameErr)
		} else {
			applyGatewayDisplayNames(grants, names)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_grants": grants,
			"revision":      revision,
		})
	})

	mux.HandleFunc("PUT /v1/networks/{network}/access-grants", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		var req struct {
			AccessGrants []struct {
				Name           string                             `json:"name"`
				RealPrefix     string                             `json:"real_prefix"`
				GatewayPeerID  string                             `json:"gateway_peer_id"`
				AllowedUserIDs []uint64                           `json:"allowed_user_ids"`
				Permissions    []overlayapi.AccessGrantPermission `json:"permissions"`
				Enabled        *bool                              `json:"enabled,omitempty"`
			} `json:"access_grants"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "message": err.Error()})
			return
		}

		allowedUsers := map[uint64]struct{}{net.OwnerUserID: {}}
		members, err := a.store.ListNetworkMembers(r.Context(), net.UID)
		if err != nil {
			storeErr(w, log, "list network members for access grants", err)
			return
		}
		for _, member := range members {
			allowedUsers[member.UserID] = struct{}{}
		}

		specs := make([]overlayapi.AccessGrantSpec, 0, len(req.AccessGrants))
		for _, entry := range req.AccessGrants {
			for _, userID := range entry.AllowedUserIDs {
				if userID == 0 {
					writeJSON(w, http.StatusBadRequest, map[string]string{
						"error":   "invalid_user",
						"message": "allowed_user_ids must be non-zero",
					})
					return
				}
				if _, ok := allowedUsers[userID]; !ok {
					writeJSON(w, http.StatusBadRequest, map[string]string{
						"error":   "invalid_user",
						"message": "user is not the network owner or a member",
					})
					return
				}
			}
			enabled := true
			if entry.Enabled != nil {
				enabled = *entry.Enabled
			}
			specs = append(specs, overlayapi.AccessGrantSpec{
				Name:           entry.Name,
				RealPrefix:     entry.RealPrefix,
				GatewayPeerID:  entry.GatewayPeerID,
				AllowedUserIDs: append([]uint64(nil), entry.AllowedUserIDs...),
				Permissions:    append([]overlayapi.AccessGrantPermission(nil), entry.Permissions...),
				Enabled:        enabled,
			})
		}

		saved, revision, err := mgr.ReplaceNetworkAccessGrants(net.UID, specs)
		if err != nil {
			switch {
			case errors.Is(err, overlayapi.ErrAccessGrantGatewayAmbiguous):
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "access_grant_gateway_ambiguous",
					"message": err.Error(),
				})
				return
			case errors.Is(err, overlayapi.ErrAccessGrantMappingUnavailable):
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "gateway_mapping_unavailable",
					"message": err.Error(),
				})
				return
			default:
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error":   "invalid_access_grant",
					"message": err.Error(),
				})
				return
			}
		}
		if saved == nil {
			saved = []overlayapi.AccessGrantView{}
		}
		if names, nameErr := gatewayDisplayNames(r.Context(), a.store, net.UID); nameErr != nil {
			log.Warn("load gateway display names", "network", net.ID, "err", nameErr)
		} else {
			applyGatewayDisplayNames(saved, names)
		}
		a.audit(r, "overlay_access_grants.put", "network:"+net.ID, map[string]any{
			"network_uid":   net.UID,
			"access_grants": len(saved),
			"revision":      revision,
		})
		log.Info("overlay access grants saved",
			"user", userOf(r), "network", net.ID, "network_uid", net.UID,
			"access_grants", len(saved), "revision", revision)
		writeJSON(w, http.StatusOK, map[string]any{
			"access_grants": saved,
			"revision":      revision,
		})
	})
}
