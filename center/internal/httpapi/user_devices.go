package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

type userDeviceView struct {
	ID         uint64     `json:"id"`
	UserID     uint64     `json:"user_id"`
	PeerID     string     `json:"peer_id"`
	Name       string     `json:"name"`
	Platform   string     `json:"platform"`
	Status     string     `json:"status"`
	Online     bool       `json:"online"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

// registerUserDeviceRoutes registers user-scoped device management (system administrators only).
func registerUserDeviceRoutes(mux *http.ServeMux, a *authState, revoker OverlayRevoker,
	sessions OverlaySessionStatus, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/users/{user_id}/devices", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		userID, err := strconv.ParseUint(r.PathValue("user_id"), 10, 64)
		if err != nil || userID == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
			return
		}
		devices, err := s.ListClientDevicesByUser(r.Context(), userID)
		if err != nil {
			storeErr(w, log, "list user devices", err)
			return
		}
		sort.Slice(devices, func(i, j int) bool {
			if devices[i].LastSeenAt.Equal(devices[j].LastSeenAt) {
				return devices[i].ID > devices[j].ID
			}
			return devices[i].LastSeenAt.After(devices[j].LastSeenAt)
		})
		out := make([]userDeviceView, 0, len(devices))
		for _, d := range devices {
			online := d.Status == store.ClientDeviceActive && sessions != nil &&
				sessions.SessionStatus(d.UserID, d.ID)
			out = append(out, userDeviceView{
				ID: d.ID, UserID: d.UserID, PeerID: d.PeerID, Name: d.Name,
				Platform: d.Platform, Status: d.Status, Online: online,
				CreatedAt: d.CreatedAt, LastSeenAt: d.LastSeenAt, RevokedAt: d.RevokedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": out})
	})

	mux.HandleFunc("DELETE /v1/users/{user_id}/devices/{device_id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		userID, err := strconv.ParseUint(r.PathValue("user_id"), 10, 64)
		if err != nil || userID == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
			return
		}
		deviceID, err := strconv.ParseUint(r.PathValue("device_id"), 10, 64)
		if err != nil || deviceID == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device id"})
			return
		}
		devices, err := s.ListClientDevicesByUser(r.Context(), userID)
		if err != nil {
			storeErr(w, log, "list user devices", err)
			return
		}
		found := false
		for _, d := range devices {
			if d.ID == deviceID {
				found = true
				break
			}
		}
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
			return
		}
		epoch, err := s.RevokeClientDevice(r.Context(), deviceID)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
			return
		}
		if err != nil {
			storeErr(w, log, "revoke client device", err)
			return
		}
		// Best effort after the credential is revoked: drop any active overlay
		// VIP/peer binding so gateways stop forwarding on their next sync.
		overlayReleased := false
		if revoker != nil {
			overlayReleased = revoker.ReleaseDevice(deviceID)
		}
		a.audit(r, "device.revoke", "device:"+strconv.FormatUint(deviceID, 10),
			map[string]any{"device_id": deviceID, "user_id": userID,
				"revocation_epoch": epoch, "overlay_released": overlayReleased})
		log.Info("client device revoked",
			"user", userOf(r), "user_id", userID, "device_id", deviceID,
			"epoch", epoch, "overlay_released", overlayReleased)
		writeJSON(w, http.StatusOK, map[string]any{
			"revoked": deviceID, "epoch": epoch, "overlay_released": overlayReleased,
		})
	})
}
