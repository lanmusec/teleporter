package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

// 机器凭据 token 命名与有效期约束。
const (
	apiTokenPrefix      = "ol-api-"
	maxAPITokenNameLen  = 64
	maxAPITokenLifetime = 10 * 365 * 24 * time.Hour
)

type apiTokenView struct {
	ID         uint64     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

func viewAPIToken(t store.APIToken) apiTokenView {
	return apiTokenView{ID: t.ID, Name: t.Name, CreatedAt: t.CreatedAt, LastUsedAt: t.LastUsedAt, ExpiresAt: t.ExpiresAt}
}

// registerAPITokenRoutes 注册 API Token 自助管理（仅 Cookie：Bearer 在
// 中间件阶段对 /v1/auth/** 一律 401）。
func registerAPITokenRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/auth/api-tokens", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		tokens, err := s.ListAPITokens(r.Context(), si.User.ID, si.Session.ActiveTeamID)
		if err != nil {
			storeErr(w, log, "list api tokens", err)
			return
		}
		out := make([]apiTokenView, 0, len(tokens))
		for _, t := range tokens {
			out = append(out, viewAPIToken(t))
		}
		writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
	})

	mux.HandleFunc("POST /v1/auth/api-tokens", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		var req struct {
			Name         string `json:"name"`
			ExpiresInSec *int64 `json:"expires_in_sec"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > maxAPITokenNameLen {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name", "message": "名称长度需在 1–64 字符"})
			return
		}
		var expiresAt *time.Time
		if req.ExpiresInSec != nil {
			sec := *req.ExpiresInSec
			if sec <= 0 || sec > int64(maxAPITokenLifetime/time.Second) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_in_sec", "message": "有效期超出允许范围"})
				return
			}
			t := time.Now().UTC().Add(time.Duration(sec) * time.Second)
			expiresAt = &t
		}
		rawHex, err := newRandomHex(32)
		if err != nil {
			storeErr(w, log, "generate api token", err)
			return
		}
		raw := apiTokenPrefix + rawHex
		sum := sha256.Sum256([]byte(raw))
		tok := store.APIToken{
			UserID:    si.User.ID,
			TeamID:    si.Session.ActiveTeamID,
			Name:      name,
			ExpiresAt: expiresAt,
			CreatedAt: time.Now().UTC(),
		}
		maxPerUserTeam := 0 // private 不启用上限
		if a.mode == ModeSaaS {
			maxPerUserTeam = maxAPITokensPerUserTeam
		}
		id, err := s.CreateAPITokenCapped(r.Context(), tok, sum[:], maxPerUserTeam)
		switch {
		case errors.Is(err, store.ErrLimit):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "limit_exceeded",
				"message": "每位用户在每个团队最多 5 个 API Token",
			})
			return
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
			return
		case err != nil:
			storeErr(w, log, "create api token", err)
			return
		}
		tok.ID = id
		a.audit(r, si.Session.ActiveTeamID, "api_token.create", fmt.Sprintf("api_token:%d", id),
			map[string]any{"name": name, "expires_at": tok.ExpiresAt})
		log.Info("api token created", "user", si.User.Username, "team_id", si.Session.ActiveTeamID, "token_id", id, "name", name)
		writeJSON(w, http.StatusOK, map[string]any{
			"token":     viewAPIToken(tok),
			"plaintext": raw,
		})
	})

	mux.HandleFunc("DELETE /v1/auth/api-tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil || id == 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
			return
		}
		if err := s.DeleteAPIToken(r.Context(), si.User.ID, si.Session.ActiveTeamID, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
				return
			}
			storeErr(w, log, "delete api token", err)
			return
		}
		a.audit(r, si.Session.ActiveTeamID, "api_token.delete", fmt.Sprintf("api_token:%d", id), nil)
		log.Info("api token deleted", "user", si.User.Username, "team_id", si.Session.ActiveTeamID, "token_id", id)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
	})
}

// —— Bearer（机器凭据）身份解析 ——

// bearerCredential 解析 Authorization 头；仅 Bearer 方案参与身份判定。
// 返回 ok=true 表示请求明确使用 Bearer（即使 token 为空），调用方必须只按
// API Token 认证、绝不回退 Cookie。
func bearerCredential(r *http.Request) (string, bool) {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		return "", false
	}
	scheme, rest, _ := strings.Cut(h, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return strings.TrimSpace(rest), true
}

// bearerAllowedPath 定义 Bearer 可访问的业务资源白名单：网络/节点/路由/ACL/
// enroll token 全部方法与中继只读列表；不含 /v1/relays/config。
func bearerAllowedPath(path, method string) bool {
	switch {
	case path == "/v1/networks" || strings.HasPrefix(path, "/v1/networks/"):
		return true
	case path == "/v1/tokens" || strings.HasPrefix(path, "/v1/tokens/"):
		return true
	case path == "/v1/relays":
		return method == http.MethodGet
	}
	return false
}

// loadBearerSession 按 API Token 构建与 Cookie 会话等价的身份上下文：
// 用户/团队取自令牌，角色按当前成员关系实时解析；过期/吊销/成员移除/
// 账号禁用一律失败（调用方返回 401）。
func (a *authState) loadBearerSession(ctx context.Context, raw string) (sessionInfo, bool) {
	if raw == "" {
		return sessionInfo{}, false
	}
	sum := sha256.Sum256([]byte(raw))
	tok, err := a.store.GetAPITokenByHash(ctx, sum[:])
	if err != nil {
		return sessionInfo{}, false
	}
	now := time.Now()
	if tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt) {
		return sessionInfo{}, false
	}
	u, err := a.store.GetUserByID(ctx, tok.UserID)
	if err != nil || u.Disabled {
		return sessionInfo{}, false
	}
	member, err := a.store.GetTeamMember(ctx, tok.TeamID, tok.UserID)
	if err != nil {
		return sessionInfo{}, false
	}
	team, err := a.store.GetTeam(ctx, tok.TeamID)
	if err != nil {
		return sessionInfo{}, false
	}
	// last_used 打点做节流：首次与每分钟最多写一次，避免每请求写库。
	if tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= time.Minute {
		if err := a.store.TouchAPIToken(ctx, tok.ID, now); err != nil {
			a.log.Warn("touch api token", "token_id", tok.ID, "err", err)
		}
	}
	sess := session{
		UserID:       u.ID,
		Username:     u.Username,
		ActiveTeamID: tok.TeamID,
		Role:         member.Role,
		Method:       "api_token",
		CreatedAt:    now,
		LastSeen:     now,
		ExpiresAt:    now.Add(sessionAbsoluteTTL),
	}
	return sessionInfo{Session: sess, User: u, Team: team}, true
}
