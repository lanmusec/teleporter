package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lanmusec/teleporter/center/internal/overlayapi"
)

// registerNetworkTargetRoutes manages per-network LAN targets. A target maps
// one real /32 to a derived virtual /32, is owned by one gateway/site, and
// carries the users allowed to reach it. The controller expands these grants
// into virtual-destination ACL rules before every gateway sync.
func registerNetworkTargetRoutes(mux *http.ServeMux, a *authState, mgr OverlayTargetManager, log *slog.Logger) {
	if mgr == nil {
		return
	}

	mux.HandleFunc("GET /v1/networks/{network}/targets", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
		if !ok {
			return
		}
		targets, revision := mgr.ListNetworkTargets(net.UID)
		if targets == nil {
			targets = []overlayapi.TargetView{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"targets":  targets,
			"revision": revision,
		})
	})

	mux.HandleFunc("PUT /v1/networks/{network}/targets", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		var req struct {
			Targets []struct {
				Name           string                        `json:"name"`
				RealPrefix     string                        `json:"real_prefix"`
				GatewayPeerID  string                        `json:"gateway_peer_id"`
				AllowedUserIDs []uint64                      `json:"allowed_user_ids"`
				Permissions    []overlayapi.TargetPermission `json:"permissions"`
				Enabled        *bool                         `json:"enabled,omitempty"`
			} `json:"targets"`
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
			storeErr(w, log, "list network members for targets", err)
			return
		}
		for _, member := range members {
			allowedUsers[member.UserID] = struct{}{}
		}

		specs := make([]overlayapi.TargetSpec, 0, len(req.Targets))
		for _, entry := range req.Targets {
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
			specs = append(specs, overlayapi.TargetSpec{
				Name:           entry.Name,
				RealPrefix:     entry.RealPrefix,
				GatewayPeerID:  entry.GatewayPeerID,
				AllowedUserIDs: append([]uint64(nil), entry.AllowedUserIDs...),
				Permissions:    append([]overlayapi.TargetPermission(nil), entry.Permissions...),
				Enabled:        enabled,
			})
		}

		saved, revision, err := mgr.ReplaceNetworkTargets(net.UID, specs)
		if err != nil {
			switch {
			case errors.Is(err, overlayapi.ErrTargetGatewayAmbiguous):
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "target_gateway_ambiguous",
					"message": err.Error(),
				})
				return
			case errors.Is(err, overlayapi.ErrTargetMappingUnavailable):
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "gateway_mapping_unavailable",
					"message": err.Error(),
				})
				return
			default:
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error":   "invalid_target",
					"message": err.Error(),
				})
				return
			}
		}
		if saved == nil {
			saved = []overlayapi.TargetView{}
		}
		a.audit(r, "overlay_targets.put", "network:"+net.ID, map[string]any{
			"network_uid": net.UID,
			"targets":     len(saved),
			"revision":    revision,
		})
		log.Info("overlay targets saved",
			"user", userOf(r), "network", net.ID, "network_uid", net.UID,
			"targets", len(saved), "revision", revision)
		writeJSON(w, http.StatusOK, map[string]any{
			"targets":  saved,
			"revision": revision,
		})
	})
}
