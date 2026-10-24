package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// registerDeviceRoutes 注册 PC 客户端设备管理（仅系统管理员）。
func registerDeviceRoutes(mux *http.ServeMux, a *authState, revoker OverlayRevoker, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		devices, err := s.ListClientDevices(r.Context())
		if err != nil {
			storeErr(w, log, "list client devices", err)
			return
		}
		usernames := make(map[uint64]string)
		if users, err := s.ListUsers(r.Context()); err == nil {
			for _, u := range users {
				usernames[u.ID] = u.Username
			}
		}
		type deviceView struct {
			store.ClientDevice
			Username string `json:"username,omitempty"`
		}
		out := make([]deviceView, 0, len(devices))
		for _, d := range devices {
			out = append(out, deviceView{ClientDevice: d, Username: usernames[d.UserID]})
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": out})
	})

	mux.HandleFunc("DELETE /v1/devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		epoch, err := s.RevokeClientDevice(r.Context(), id)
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
			overlayReleased = revoker.ReleaseDevice(id)
		}
		a.audit(r, "device.revoke", "device:"+strconv.FormatUint(id, 10),
			map[string]any{"device_id": id, "revocation_epoch": epoch, "overlay_released": overlayReleased})
		log.Info("client device revoked",
			"user", userOf(r), "device_id", id, "epoch", epoch, "overlay_released", overlayReleased)
		writeJSON(w, http.StatusOK, map[string]any{
			"revoked": id, "epoch": epoch, "overlay_released": overlayReleased,
		})
	})
}
