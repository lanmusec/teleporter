package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

const (
	maxGatewayInviteCreatesPerMinute = 10
	gatewayInviteRateWindow          = time.Minute
	maxGatewayInviteCreateBody       = 1024
	gatewayInviteIDAttempts          = 3
)

// gatewayInviteRateLimiter 是进程内滑动窗口，仅抑制误操作；多实例部署下各
// 实例独立计数，不作为安全边界。数据库待接入上限仍是权威约束。
type gatewayInviteRateLimiter struct {
	mu       sync.Mutex
	attempts map[uint64][]time.Time
}

func newGatewayInviteRateLimiter() *gatewayInviteRateLimiter {
	return &gatewayInviteRateLimiter{attempts: make(map[uint64][]time.Time)}
}

// allow 记录一次创建尝试；窗口内达到上限时拒绝，且不写入新记录。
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

// gatewayInviteView 是邀请的可公开视图；不含明文或 secret hash。
type gatewayInviteView struct {
	ID                string    `json:"id"`
	Network           string    `json:"network"`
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
		if err := decodeEmptyJSONObject(w, r); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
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
				ID:         id,
				NetworkUID: net.UID,
				CreatedBy:  si.User.ID,
				ExpiresAt:  now.Add(store.GatewayInviteTTL),
				CreatedAt:  now,
			}
			sum := sha256.Sum256([]byte(plaintext))
			err = a.store.CreateGatewayInvite(r.Context(), inv, sum[:])
			switch {
			case errors.Is(err, store.ErrExists):
				continue
			case errors.Is(err, store.ErrGatewayInviteLimit):
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "invite_limit"})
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
				"network":     net.ID,
				"network_uid": net.UID,
				"expires_at":  inv.ExpiresAt,
				"created_by":  inv.CreatedBy,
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

// decodeEmptyJSONObject 只接受空体或空 JSON 对象，拒绝旧版的 ttl_sec/uses/
// network 等字段，避免把旧调用静默解释为一次性邀请。
func decodeEmptyJSONObject(w http.ResponseWriter, r *http.Request) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxGatewayInviteCreateBody))
	if err != nil {
		return err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var req map[string]json.RawMessage
	if err := dec.Decode(&req); err != nil {
		return err
	}
	if req == nil || len(req) != 0 {
		return errors.New("body must be an empty JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}

func (a *authState) gatewayInviteView(ctx context.Context, net store.Network, inv store.GatewayInvite) (gatewayInviteView, error) {
	views, err := a.gatewayInviteViews(ctx, net, []store.GatewayInvite{inv})
	if err != nil {
		return gatewayInviteView{}, err
	}
	return views[0], nil
}

// gatewayInviteViews 组装视图；每个不同创建者至多查询一次用户名，用户已
// 删除时省略用户名（存量邀请仍可撤销）。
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
			CreatedBy:         inv.CreatedBy,
			CreatedByUsername: names[inv.CreatedBy],
			ExpiresAt:         inv.ExpiresAt,
			CreatedAt:         inv.CreatedAt,
		})
	}
	return views, nil
}

// newGatewayInviteSecret 生成邀请明文（tp-enr- 前缀 + 48 hex，192 bit 熵）。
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
