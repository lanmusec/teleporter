package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// registerUserRoutes registers system administrator user management (admin-only).
func registerUserRoutes(mux *http.ServeMux, a *authState, revoker OverlayRevoker, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/users", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		users, err := s.ListUsers(r.Context())
		if err != nil {
			storeErr(w, log, "list users", err)
			return
		}
		if users == nil {
			users = []store.User{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": users})
	})

	mux.HandleFunc("POST /v1/users", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		username := req.Username
		if err := validateUsername(username); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_username", "message": err.Error()})
			return
		}
		if err := validatePassword(req.Password); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_password", "message": err.Error()})
			return
		}
		role := req.Role
		if role == "" {
			role = store.UserRoleUser
		}
		if !store.ValidUserRole(role) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_role"})
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			return
		}
		id, err := s.CreateUser(r.Context(), store.User{
			Username:           username,
			PasswordHash:       string(hash),
			Role:               role,
			MustChangePassword: true,
		})
		switch {
		case err == nil:
		case errors.Is(err, store.ErrExists):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user_exists", "message": "username already exists"})
			return
		case errors.Is(err, store.ErrInvalidArgument):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_user"})
			return
		default:
			storeErr(w, log, "create user", err)
			return
		}
		u, err := s.GetUserByID(r.Context(), id)
		if err != nil {
			storeErr(w, log, "load created user", err)
			return
		}
		a.audit(r, "user.create", auditTargetUser(u.ID), map[string]any{"username": u.Username, "role": u.Role})
		log.Info("user created", "actor", userOf(r), "username", u.Username, "role", u.Role)
		writeJSON(w, http.StatusOK, map[string]any{"user": u})
	})

	mux.HandleFunc("PUT /v1/users/{id}/password", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireAdmin(w, r)
		if !ok {
			return
		}
		id, ok := parseUserID(w, r)
		if !ok {
			return
		}
		var req struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if err := validatePassword(req.Password); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_password", "message": err.Error()})
			return
		}
		target, err := s.GetUserByID(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
				return
			}
			storeErr(w, log, "get user", err)
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			return
		}
		if err := s.SetUserPasswordHash(r.Context(), id, string(hash)); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
				return
			}
			storeErr(w, log, "set password", err)
			return
		}
		self := target.ID == si.User.ID
		// An administrator resetting another user's password forces a password
		// change at next login and revokes all sessions. Resetting one's own
		// password (via the admin endpoint) is equivalent to a self-service
		// change: keep the current session and revoke the others.
		mustChange := !self
		if err := s.SetUserMustChangePassword(r.Context(), id, mustChange); err != nil {
			log.Warn("set must_change_password", "user_id", id, "err", err)
		}
		except := ""
		if self {
			except = si.Token
		}
		if err := a.revokeUserSessions(r.Context(), id, except); err != nil {
			a.storageUnavailable(w, err)
			return
		}
		a.audit(r, "admin.reset_password", auditTargetUser(id),
			map[string]any{"username": target.Username, "self": self, "must_change_password": mustChange})
		log.Info("user password reset", "actor", si.User.Username, "target", target.Username, "self", self)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("PUT /v1/users/{id}/disabled", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireAdmin(w, r)
		if !ok {
			return
		}
		id, ok := parseUserID(w, r)
		if !ok {
			return
		}
		var req struct {
			Disabled bool `json:"disabled"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		target, err := s.GetUserByID(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
				return
			}
			storeErr(w, log, "get user", err)
			return
		}
		if req.Disabled && target.ID == si.User.ID {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "self_disable"})
			return
		}
		if err := s.SetUserDisabled(r.Context(), id, req.Disabled); err != nil {
			switch {
			case errors.Is(err, store.ErrLastAdmin):
				writeJSON(w, http.StatusConflict, map[string]string{"error": "last_admin"})
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
			default:
				storeErr(w, log, "set user disabled", err)
			}
			return
		}
		overlayReleased := 0
		if req.Disabled && revoker != nil {
			devices, err := s.ListClientDevicesByUser(r.Context(), id)
			if err != nil {
				log.Warn("list devices for overlay release", "user_id", id, "err", err)
			} else {
				for _, device := range devices {
					if revoker.ReleaseDevice(device.ID) {
						overlayReleased++
					}
				}
			}
		}
		if req.Disabled {
			if err := a.revokeUserSessions(r.Context(), id, ""); err != nil {
				a.storageUnavailable(w, err)
				return
			}
		}
		action := "user.enable"
		if req.Disabled {
			action = "user.disable"
		}
		a.audit(r, action, auditTargetUser(id), map[string]any{
			"username": target.Username, "overlay_released": overlayReleased,
		})
		log.Info("user disabled state changed",
			"actor", si.User.Username, "target", target.Username,
			"disabled", req.Disabled, "overlay_released", overlayReleased)
		target.Disabled = req.Disabled
		writeJSON(w, http.StatusOK, map[string]any{
			"user": target, "overlay_released": overlayReleased,
		})
	})

	mux.HandleFunc("PUT /v1/users/{id}/role", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireAdmin(w, r)
		if !ok {
			return
		}
		id, ok := parseUserID(w, r)
		if !ok {
			return
		}
		var req struct {
			Role string `json:"role"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !store.ValidUserRole(req.Role) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_role"})
			return
		}
		target, err := s.GetUserByID(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
				return
			}
			storeErr(w, log, "get user", err)
			return
		}
		if err := s.SetUserRole(r.Context(), id, req.Role); err != nil {
			switch {
			case errors.Is(err, store.ErrLastAdmin):
				writeJSON(w, http.StatusConflict, map[string]string{"error": "last_admin"})
			case errors.Is(err, store.ErrInvalidArgument):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_role"})
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user_not_found"})
			default:
				storeErr(w, log, "set user role", err)
			}
			return
		}
		a.audit(r, "user.role", auditTargetUser(id),
			map[string]any{"username": target.Username, "from": target.Role, "to": req.Role})
		log.Info("user role changed", "actor", si.User.Username, "target", target.Username, "from", target.Role, "to", req.Role)
		target.Role = req.Role
		writeJSON(w, http.StatusOK, map[string]any{"user": target})
	})
}

func parseUserID(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return 0, false
	}
	return id, true
}
