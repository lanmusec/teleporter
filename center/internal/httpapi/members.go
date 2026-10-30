package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// registerMemberRoutes registers network read-only member management: reads are
// open to everyone who can see the network, writes are owner/admin only.
func registerMemberRoutes(mux *http.ServeMux, a *authState, membership OverlayMembership, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/networks/{network}/members", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
		if !ok {
			return
		}
		members, err := s.ListNetworkMembers(r.Context(), net.UID)
		if err != nil {
			storeErr(w, log, "list network members", err)
			return
		}
		if members == nil {
			members = []store.NetworkMember{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"members": members})
	})

	mux.HandleFunc("POST /v1/networks/{network}/members", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		si, _ := sessionFrom(r)
		var req struct {
			Username string `json:"username"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		username := strings.TrimSpace(req.Username)
		if username == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username_required"})
			return
		}
		u, err := s.GetUserByUsername(r.Context(), username)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
				return
			}
			storeErr(w, log, "get member user", err)
			return
		}
		if u.Disabled {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user_disabled"})
			return
		}
		if err := s.AddNetworkMember(r.Context(), net.UID, u.ID, si.User.ID); err != nil {
			switch {
			case errors.Is(err, store.ErrExists):
				writeJSON(w, http.StatusConflict, map[string]string{"error": "already_member"})
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
			case errors.Is(err, store.ErrUserDisabled):
				writeJSON(w, http.StatusConflict, map[string]string{"error": "user_disabled"})
			case errors.Is(err, store.ErrInvalidArgument):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_member"})
			default:
				storeErr(w, log, "add network member", err)
			}
			return
		}
		member, err := s.GetNetworkMember(r.Context(), net.UID, u.ID)
		if err != nil {
			storeErr(w, log, "load network member", err)
			return
		}
		member.Username = u.Username
		a.audit(r, "member.add", auditTargetUser(u.ID),
			map[string]any{"network": net.ID, "network_uid": net.UID, "username": u.Username})
		log.Info("network member added", "actor", si.User.Username, "network", net.ID, "user", u.Username)
		writeJSON(w, http.StatusOK, map[string]any{"member": member})
	})

	mux.HandleFunc("DELETE /v1/networks/{network}/members/{user_id}", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		si, _ := sessionFrom(r)
		userID, err := strconv.ParseUint(r.PathValue("user_id"), 10, 64)
		if err != nil || userID == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
			return
		}
		if userID == net.OwnerUserID {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "owner_remove", "message": "cannot remove the network owner"})
			return
		}
		username := ""
		if u, err := s.GetUserByID(r.Context(), userID); err == nil {
			username = u.Username
		}
		if err := s.RemoveNetworkMember(r.Context(), net.UID, userID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "member_not_found"})
				return
			}
			storeErr(w, log, "remove network member", err)
			return
		}
		overlayReleased := 0
		var overlayRevision uint64
		if membership != nil {
			devices, err := s.ListClientDevicesByUser(r.Context(), userID)
			if err != nil {
				log.Warn("list devices for overlay release", "user_id", userID, "err", err)
			} else {
				deviceIDs := make([]uint64, 0, len(devices))
				for _, device := range devices {
					deviceIDs = append(deviceIDs, device.ID)
				}
				var affected []uint64
				affected, overlayRevision = membership.RemoveNetworkBindings(net.UID, deviceIDs)
				overlayReleased = len(affected)
			}
		}
		a.audit(r, "member.remove", auditTargetUser(userID),
			map[string]any{
				"network": net.ID, "network_uid": net.UID, "username": username,
				"overlay_released": overlayReleased, "overlay_revision": overlayRevision,
			})
		log.Info("network member removed",
			"actor", si.User.Username, "network", net.ID, "user_id", userID,
			"overlay_released", overlayReleased, "overlay_revision", overlayRevision)
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":          userID,
			"overlay_released": overlayReleased,
			"overlay_revision": overlayRevision,
		})
	})
}
