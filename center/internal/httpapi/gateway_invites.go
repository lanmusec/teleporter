package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

const (
	maxGatewayInviteCreatesPerMinute = 10
	gatewayInviteRateWindow          = time.Minute
	gatewayInviteIDAttempts          = 3
)

// gatewayInviteRateLimiter is an in-process sliding window that only dampens
// accidental repeated actions; in multi-instance deployments each instance
// counts independently and it is not a security boundary. The database
// pending-invite cap remains the authoritative constraint.
type gatewayInviteRateLimiter struct {
	mu       sync.Mutex
	attempts map[uint64][]time.Time
}

func newGatewayInviteRateLimiter() *gatewayInviteRateLimiter {
	return &gatewayInviteRateLimiter{attempts: make(map[uint64][]time.Time)}
}

// allow records one creation attempt; when the window's cap is reached it rejects and does not record a new entry.
func (l *gatewayInviteRateLimiter) allow(userID uint64, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-gatewayInviteRateWindow)
	old := l.attempts[userID]
	kept := old[:0]
	for _, at := range old {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	if len(kept) >= maxGatewayInviteCreatesPerMinute {
		l.attempts[userID] = kept
		return false
	}
	l.attempts[userID] = append(kept, now)
	return true
}

// gatewayInviteView is the publicly visible view of an invite; it contains no plaintext or secret hash.
type gatewayInviteView struct {
	ID                string    `json:"id"`
	Network           string    `json:"network"`
	DisplayName       string    `json:"display_name,omitempty"`
	CreatedBy         uint64    `json:"created_by,omitempty"`
	CreatedByUsername string    `json:"created_by_username,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
	CreatedAt         time.Time `json:"created_at"`
}

func registerGatewayInviteRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	mux.HandleFunc("GET /v1/networks/{network}/gateway-invites", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
		if !ok {
			return
		}
		invites, err := a.store.ListGatewayInvites(r.Context(), net.UID, time.Now())
		if err != nil {
			storeErr(w, log, "list gateway invites", err)
			return
		}
		views, err := a.gatewayInviteViews(r.Context(), net, invites)
		if err != nil {
			storeErr(w, log, "gateway invite view", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"invites": views})
	})

	mux.HandleFunc("POST /v1/networks/{network}/gateway-invites", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if !a.inviteLimiter.allow(si.User.ID, time.Now()) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
			return
		}
		displayName, err := decodeDisplayNameBody(w, r)
		if err != nil {
			writeDisplayNameDecodeError(w, err)
			return
		}

		for attempt := 0; attempt < gatewayInviteIDAttempts; attempt++ {
			plaintext, err := newGatewayInviteSecret()
			if err != nil {
				storeErr(w, log, "generate gateway invite", err)
				return
			}
			id, err := newRandomHex(8)
			if err != nil {
				storeErr(w, log, "generate gateway invite id", err)
				return
			}
			now := time.Now().UTC()
			inv := store.GatewayInvite{
				ID:          id,
				NetworkUID:  net.UID,
				CreatedBy:   si.User.ID,
				DisplayName: displayName,
				ExpiresAt:   now.Add(store.GatewayInviteTTL),
				CreatedAt:   now,
			}
			sum := sha256.Sum256([]byte(plaintext))
			err = a.store.CreateGatewayInvite(r.Context(), inv, sum[:])
			switch {
			case errors.Is(err, store.ErrExists):
				continue
			case errors.Is(err, store.ErrGatewayInviteLimit):
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "invite_limit"})
				return
			case errors.Is(err, store.ErrNameConflict):
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "display_name_conflict",
					"message": "display_name is already used in this network",
				})
				return
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			case err != nil:
				storeErr(w, log, "create gateway invite", err)
				return
			}

			view, err := a.gatewayInviteView(r.Context(), net, inv)
			if err != nil {
				storeErr(w, log, "gateway invite view", err)
				return
			}
			a.audit(r, "gateway_invite.create", "gateway_invite:"+inv.ID, map[string]any{
				"network":      net.ID,
				"network_uid":  net.UID,
				"display_name": inv.DisplayName,
				"expires_at":   inv.ExpiresAt,
				"created_by":   inv.CreatedBy,
			})
			log.Info("gateway invite created",
				"user", si.User.Username,
				"id", inv.ID, "network", net.ID, "network_uid", net.UID,
				"expires_at", inv.ExpiresAt)
			writeJSON(w, http.StatusCreated, map[string]any{"invite": view, "plaintext": plaintext})
			return
		}
		log.Error("generate unique gateway invite id failed", "network", net.ID, "network_uid", net.UID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
	})

	mux.HandleFunc("DELETE /v1/networks/{network}/gateway-invites/{id}", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		id := r.PathValue("id")
		if err := a.store.DeleteGatewayInvite(r.Context(), net.UID, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			}
			storeErr(w, log, "delete gateway invite", err)
			return
		}
		si, _ := sessionFrom(r)
		a.audit(r, "gateway_invite.revoke", "gateway_invite:"+id, map[string]any{
			"network":     net.ID,
			"network_uid": net.UID,
		})
		log.Info("gateway invite revoked", "user", si.User.Username, "id", id, "network", net.ID)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
	})
}

func (a *authState) gatewayInviteView(ctx context.Context, net store.Network, inv store.GatewayInvite) (gatewayInviteView, error) {
	views, err := a.gatewayInviteViews(ctx, net, []store.GatewayInvite{inv})
	if err != nil {
		return gatewayInviteView{}, err
	}
	return views[0], nil
}

// gatewayInviteViews assembles views; the username of each distinct creator is
// looked up at most once, and omitted when the user has been deleted (existing
// invites can still be revoked).
func (a *authState) gatewayInviteViews(ctx context.Context, net store.Network, invites []store.GatewayInvite) ([]gatewayInviteView, error) {
	names := make(map[uint64]string)
	for _, inv := range invites {
		if inv.CreatedBy == 0 {
			continue
		}
		if _, seen := names[inv.CreatedBy]; seen {
			continue
		}
		u, err := a.store.GetUserByID(ctx, inv.CreatedBy)
		switch {
		case err == nil:
			names[inv.CreatedBy] = u.Username
		case errors.Is(err, store.ErrNotFound):
			names[inv.CreatedBy] = ""
		default:
			return nil, err
		}
	}
	views := make([]gatewayInviteView, 0, len(invites))
	for _, inv := range invites {
		views = append(views, gatewayInviteView{
			ID:                inv.ID,
			Network:           net.ID,
			DisplayName:       inv.DisplayName,
			CreatedBy:         inv.CreatedBy,
			CreatedByUsername: names[inv.CreatedBy],
			ExpiresAt:         inv.ExpiresAt,
			CreatedAt:         inv.CreatedAt,
		})
	}
	return views, nil
}

// newGatewayInviteSecret generates the invite plaintext (tp-enr- prefix + 48 hex chars, 192 bits of entropy).
func newGatewayInviteSecret() (string, error) {
	s, err := newRandomHex(24)
	if err != nil {
		return "", err
	}
	return "tp-enr-" + s, nil
}

func newRandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
