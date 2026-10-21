package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/internal/registry/store"
)

// 硬上限（saas；private 不启用）。
const (
	maxTeamsPerUser    = 3
	maxNetworksPerTeam = 10
	maxTokensPerTeam   = 20
	maxMembersPerTeam  = 20
)

// registerTeamRoutes 注册团队/成员与私有用户管理端点。
func registerTeamRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	s := a.store

	mux.HandleFunc("GET /v1/teams", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		teams, err := a.teamsForUser(r.Context(), si.User.ID)
		if err != nil {
			storeErr(w, log, "list teams", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"teams": teams})
	})

	mux.HandleFunc("POST /v1/teams", func(w http.ResponseWriter, r *http.Request) {
		if a.mode == ModePrivate {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "teams_disabled",
				"message": "私有部署仅允许单一默认团队",
			})
			return
		}
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 64 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name", "message": "团队名称长度需在 1–64 字符"})
			return
		}
		ctx := r.Context()
		var teamID uint64
		for attempt := 0; attempt < 5; attempt++ {
			team := store.Team{Slug: newTeamSlug(name, 6), Name: name, Kind: store.TeamOrg}
			id, err := s.CreateTeamWithOwnerCapped(ctx, team, si.User.ID, maxTeamsPerUser)
			if err == nil {
				teamID = id
				break
			}
			if errors.Is(err, store.ErrLimit) {
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "limit_exceeded",
					"message": "每个用户最多 3 个团队（含个人空间）",
				})
				return
			}
			if errors.Is(err, store.ErrExists) {
				continue
			}
			storeErr(w, log, "create team", err)
			return
		}
		if teamID == 0 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "slug_conflict", "message": "团队标识冲突，请重试"})
			return
		}
		// 建队后切换 active_team（轮换会话）。
		if err := a.rotateSession(ctx, w, si.Token, func(sess *session) {
			sess.ActiveTeamID = teamID
			sess.Role = store.RoleOwner
		}); err != nil {
			a.log.Warn("rotate session after create team", "err", err)
		}
		payload, err := a.authPayload(ctx, si.User, teamID)
		if err != nil {
			storeErr(w, log, "team payload", err)
			return
		}
		a.auditWithRoles(ctx, r, teamID, si.User.ID, si.User.Username, store.RoleOwner,
			"team.create", fmt.Sprintf("team:%d", teamID), map[string]any{"name": name})
		log.Info("team created", "user", si.User.Username, "team_id", teamID, "name", name)
		writeJSON(w, http.StatusOK, payload)
	})

	mux.HandleFunc("PUT /v1/teams/{id}", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleOwner)
		if !ok {
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 64 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name", "message": "团队名称长度需在 1–64 字符"})
			return
		}
		if err := s.UpdateTeam(r.Context(), team.ID, name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
				return
			}
			storeErr(w, log, "update team", err)
			return
		}
		a.audit(r, team.ID, "team.update", fmt.Sprintf("team:%d", team.ID), map[string]any{"name": name})
		log.Info("team renamed", "user", userOf(r), "team_id", team.ID, "name", name)
		writeJSON(w, http.StatusOK, map[string]any{"team": teamView{ID: team.ID, Name: name, Kind: team.Kind, Role: store.RoleOwner}})
	})

	mux.HandleFunc("DELETE /v1/teams/{id}", func(w http.ResponseWriter, r *http.Request) {
		team, _, si, ok := a.teamAccess(w, r, store.RoleOwner)
		if !ok {
			return
		}
		if a.mode == ModePrivate {
			// private 恒有且仅有一个默认团队；删除会导致下次启动无团队可用。
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "team_deletion_disabled",
				"message": "私有部署的默认团队不可删除",
			})
			return
		}
		if team.Kind == store.TeamPersonal {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "personal_team_immutable",
				"message": "个人空间不可删除",
			})
			return
		}
		members, err := s.ListTeamMembers(r.Context(), team.ID)
		if err != nil {
			storeErr(w, log, "list team members", err)
			return
		}
		if len(members) > 1 {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "team_not_empty",
				"message": "团队仍有其他成员（须先移除或移交）",
			})
			return
		}
		if err := s.DeleteTeam(r.Context(), team.ID); err != nil {
			if errors.Is(err, store.ErrNotEmpty) {
				writeJSON(w, http.StatusConflict, map[string]string{
					"error":   "team_not_empty",
					"message": "团队仍有网络、未使用的邀请或其他成员，无法删除",
				})
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
				return
			}
			storeErr(w, log, "delete team", err)
			return
		}
		if err := a.revokeAllTeamSessions(r.Context(), team.ID); err != nil {
			a.log.Warn("revoke team sessions after delete", "team_id", team.ID, "err", err)
		}
		if si.Session.ActiveTeamID == team.ID {
			clearSessionCookie(w, a.secure)
		}
		a.audit(r, team.ID, "team.delete", fmt.Sprintf("team:%d", team.ID), map[string]any{"name": team.Name})
		log.Info("team deleted", "user", userOf(r), "team_id", team.ID)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": team.ID})
	})

	mux.HandleFunc("POST /v1/teams/{id}/transfer-owner", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleOwner)
		if !ok {
			return
		}
		if team.Kind == store.TeamPersonal {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "personal_team_immutable",
				"message": "个人空间不可移交",
			})
			return
		}
		var req struct {
			UserID uint64 `json:"user_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.UserID == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_id: required"})
			return
		}
		err := s.TransferTeamOwner(r.Context(), team.ID, req.UserID)
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "member not found"})
			return
		case errors.Is(err, store.ErrUserDisabled):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user_disabled", "message": "目标成员已被禁用"})
			return
		case err != nil:
			storeErr(w, log, "transfer team owner", err)
			return
		}
		// 角色每次请求实时解析；不撤销任何会话。
		a.audit(r, team.ID, "team.transfer_owner", fmt.Sprintf("team:%d", team.ID),
			map[string]any{"new_owner_user_id": req.UserID})
		log.Info("team owner transferred", "user", userOf(r), "team_id", team.ID, "new_owner", req.UserID)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /v1/teams/{id}/members", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleViewer)
		if !ok {
			return
		}
		members, err := s.ListTeamMembers(r.Context(), team.ID)
		if err != nil {
			storeErr(w, log, "list team members", err)
			return
		}
		out := make([]map[string]any, 0, len(members))
		for _, m := range members {
			u, err := s.GetUserByID(r.Context(), m.UserID)
			if err != nil {
				continue
			}
			out = append(out, map[string]any{
				"user_id":   u.ID,
				"username":  u.Username,
				"email":     u.Email,
				"role":      m.Role,
				"joined_at": m.JoinedAt,
				"disabled":  u.Disabled,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"members": out})
	})

	mux.HandleFunc("PUT /v1/teams/{id}/members/{user_id}", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleOwner)
		if !ok {
			return
		}
		uid, err := strconv.ParseUint(r.PathValue("user_id"), 10, 64)
		if err != nil || uid == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user_id"})
			return
		}
		var req struct {
			Role store.TeamRole `json:"role"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		switch req.Role {
		case store.RoleAdmin, store.RoleOperator, store.RoleViewer:
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_role",
				"message": "角色仅允许 admin/operator/viewer（owner 只能通过移交产生）",
			})
			return
		}
		err = s.SetTeamMemberRole(r.Context(), team.ID, uid, req.Role)
		switch {
		case errors.Is(err, store.ErrOwnerImmutable):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "owner_immutable", "message": "主管理员不可被降级"})
			return
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "member not found"})
			return
		case err != nil:
			storeErr(w, log, "set team member role", err)
			return
		}
		// 降级回收（设计 §4）：降为 operator 撤销其创建的邀请；降为 viewer
		// 再撤销 enroll token（邀请一并撤销）。admin→operator 不撤销 enroll token。
		switch req.Role {
		case store.RoleOperator:
			if _, err := s.DeleteTeamInvitesCreatedBy(r.Context(), team.ID, uid); err != nil {
				log.Warn("revoke member invites", "team_id", team.ID, "user_id", uid, "err", err)
			}
		case store.RoleViewer:
			if _, err := s.DeleteTokensCreatedBy(r.Context(), team.ID, uid); err != nil {
				log.Warn("revoke member enroll tokens", "team_id", team.ID, "user_id", uid, "err", err)
			}
			if _, err := s.DeleteTeamInvitesCreatedBy(r.Context(), team.ID, uid); err != nil {
				log.Warn("revoke member invites", "team_id", team.ID, "user_id", uid, "err", err)
			}
		}
		a.audit(r, team.ID, "member.role", fmt.Sprintf("user:%d", uid),
			map[string]any{"role": string(req.Role)})
		log.Info("team member role changed", "user", userOf(r), "team_id", team.ID, "member", uid, "role", req.Role)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("DELETE /v1/teams/{id}/members/{user_id}", func(w http.ResponseWriter, r *http.Request) {
		team, actorMember, si, ok := a.teamAccess(w, r, store.RoleViewer)
		if !ok {
			return
		}
		uid, err := strconv.ParseUint(r.PathValue("user_id"), 10, 64)
		if err != nil || uid == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user_id"})
			return
		}
		target, err := s.GetTeamMember(r.Context(), team.ID, uid)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "member not found"})
			return
		}
		if target.Role == store.RoleOwner {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "owner_immutable",
				"message": "主管理员不可被移除（须先移交）",
			})
			return
		}
		self := uid == si.User.ID
		if !self && actorMember.Role != store.RoleOwner {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden", "message": "仅主管理员可移除他人"})
			return
		}
		if err := s.RemoveTeamMember(r.Context(), team.ID, uid); err != nil {
			if errors.Is(err, store.ErrOwnerImmutable) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "owner_immutable"})
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "member not found"})
				return
			}
			storeErr(w, log, "remove team member", err)
			return
		}
		// 离职回收：该团队会话 + API Token + 其创建的 enroll token / 邀请。
		if err := a.revokeTeamSessions(r.Context(), team.ID, uid, ""); err != nil {
			a.log.Warn("revoke member sessions", "team_id", team.ID, "user_id", uid, "err", err)
		}
		if n, err := s.DeleteAPITokensForUserTeam(r.Context(), uid, team.ID); err != nil {
			log.Warn("revoke member api tokens", "team_id", team.ID, "user_id", uid, "err", err)
		} else if n > 0 {
			log.Info("member api tokens revoked", "team_id", team.ID, "user_id", uid, "count", n)
		}
		if n, err := s.DeleteTokensCreatedBy(r.Context(), team.ID, uid); err != nil {
			log.Warn("revoke member enroll tokens", "team_id", team.ID, "user_id", uid, "err", err)
		} else if n > 0 {
			log.Info("member enroll tokens revoked", "team_id", team.ID, "user_id", uid, "count", n)
		}
		if _, err := s.DeleteTeamInvitesCreatedBy(r.Context(), team.ID, uid); err != nil {
			log.Warn("revoke member invites", "team_id", team.ID, "user_id", uid, "err", err)
		}
		if self && si.Session.ActiveTeamID == team.ID {
			clearSessionCookie(w, a.secure)
		}
		action := "member.remove"
		if self {
			action = "member.leave"
		}
		a.audit(r, team.ID, action, fmt.Sprintf("user:%d", uid), map[string]any{"self": self})
		log.Info("team member removed", "user", userOf(r), "team_id", team.ID, "member", uid, "self", self)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// —— 私有模式用户管理（saas 404）——

	mux.HandleFunc("GET /v1/users", func(w http.ResponseWriter, r *http.Request) {
		_, team, ok := a.privateOwner(w, r)
		if !ok {
			return
		}
		members, err := s.ListTeamMembers(r.Context(), team.ID)
		if err != nil {
			storeErr(w, log, "list users", err)
			return
		}
		out := make([]map[string]any, 0, len(members))
		for _, m := range members {
			u, err := s.GetUserByID(r.Context(), m.UserID)
			if err != nil {
				continue
			}
			out = append(out, map[string]any{
				"id":                   u.ID,
				"username":             u.Username,
				"email":                u.Email,
				"role":                 m.Role,
				"disabled":             u.Disabled,
				"email_verified":       u.EmailVerified,
				"must_change_password": u.MustChangePassword,
				"totp_enabled":         u.TOTPEnabled,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": out})
	})

	mux.HandleFunc("POST /v1/users", func(w http.ResponseWriter, r *http.Request) {
		_, team, ok := a.privateOwner(w, r)
		if !ok {
			return
		}
		var req struct {
			Username string         `json:"username"`
			Email    string         `json:"email"`
			Password string         `json:"password"`
			Role     store.TeamRole `json:"role"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		username := strings.TrimSpace(req.Username)
		if err := validateUsername(username); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username", "message": err.Error()})
			return
		}
		switch req.Role {
		case store.RoleAdmin, store.RoleOperator, store.RoleViewer:
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_role",
				"message": "角色仅允许 admin/operator/viewer（不能创建主管理员）",
			})
			return
		}
		if len(req.Password) < 8 || len(req.Password) > 72 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password", "message": "密码长度需在 8–72 字节"})
			return
		}
		var email string
		if strings.TrimSpace(req.Email) != "" {
			e, err := normalizeEmail(req.Email)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email", "message": "邮箱格式不正确"})
				return
			}
			email = e
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			return
		}
		u := store.User{
			Username:           username,
			Email:              email,
			PasswordHash:       string(hash),
			EmailVerified:      true, // 私有账号由主管理员创建，视为已验证
			MustChangePassword: true,
		}
		uid, err := s.CreateUserWithTeamMember(r.Context(), u, team.ID, req.Role)
		if errors.Is(err, store.ErrExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user_exists", "message": "用户名或邮箱已存在"})
			return
		}
		if err != nil {
			storeErr(w, log, "create user", err)
			return
		}
		u.ID = uid
		a.audit(r, team.ID, "user.create", fmt.Sprintf("user:%d", uid), map[string]any{"role": string(req.Role), "username": username})
		log.Info("private user created", "actor", userOf(r), "user", username, "team_id", team.ID, "role", req.Role)
		writeJSON(w, http.StatusOK, map[string]any{"user": map[string]any{
			"id":                   u.ID,
			"username":             u.Username,
			"email":                u.Email,
			"role":                 req.Role,
			"disabled":             false,
			"email_verified":       true,
			"must_change_password": true,
			"totp_enabled":         false,
		}})
	})

	mux.HandleFunc("PUT /v1/users/{id}/password", func(w http.ResponseWriter, r *http.Request) {
		_, team, ok := a.privateOwner(w, r)
		if !ok {
			return
		}
		uid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil || uid == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		if _, err := s.GetTeamMember(r.Context(), team.ID, uid); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		var req struct {
			Password    string `json:"password"`
			NewPassword string `json:"new_password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		password := req.NewPassword
		if password == "" {
			password = req.Password
		}
		if len(password) < 8 || len(password) > 72 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password", "message": "密码长度需在 8–72 字节"})
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			return
		}
		if err := s.SetUserPasswordHash(r.Context(), uid, string(hash)); err != nil {
			storeErr(w, log, "reset password", err)
			return
		}
		if err := s.SetUserMustChangePassword(r.Context(), uid, true); err != nil {
			log.Warn("set must_change_password", "user_id", uid, "err", err)
		}
		if err := a.revokeUserSessions(r.Context(), uid, ""); err != nil {
			a.log.Warn("revoke sessions after password reset", "user_id", uid, "err", err)
		}
		if n, err := s.DeleteAPITokensForUser(r.Context(), uid); err != nil {
			log.Warn("admin reset: revoke api tokens", "user_id", uid, "err", err)
		} else if n > 0 {
			log.Info("api tokens revoked on admin reset", "user_id", uid, "count", n)
		}
		a.audit(r, team.ID, "user.reset_password", fmt.Sprintf("user:%d", uid), nil)
		log.Info("private user password reset", "actor", userOf(r), "user_id", uid)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("PUT /v1/users/{id}/disabled", func(w http.ResponseWriter, r *http.Request) {
		si, team, ok := a.privateOwner(w, r)
		if !ok {
			return
		}
		uid, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil || uid == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		if _, err := s.GetTeamMember(r.Context(), team.ID, uid); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		var req struct {
			Disabled *bool `json:"disabled"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Disabled == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "disabled: required"})
			return
		}
		if *req.Disabled {
			if uid == si.User.ID {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "owner_immutable", "message": "主管理员不可禁用自身"})
				return
			}
			// 原子校验"非任一团队 owner"并禁用（与 transfer-owner 通过行锁串行化）。
			err := s.DisableUserIfNotOwner(r.Context(), uid)
			switch {
			case errors.Is(err, store.ErrOwnerImmutable):
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "owner_immutable",
					"message": "主管理员不可被禁用（须先移交）",
				})
				return
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
				return
			case err != nil:
				storeErr(w, log, "disable user", err)
				return
			}
		} else if err := s.SetUserDisabled(r.Context(), uid, false); err != nil {
			storeErr(w, log, "set user disabled", err)
			return
		}
		if *req.Disabled {
			if err := a.revokeUserSessions(r.Context(), uid, ""); err != nil {
				a.log.Warn("revoke sessions after disable", "user_id", uid, "err", err)
			}
			if n, err := s.DeleteAPITokensForUser(r.Context(), uid); err != nil {
				log.Warn("disable user: revoke api tokens", "user_id", uid, "err", err)
			} else if n > 0 {
				log.Info("api tokens revoked on disable", "user_id", uid, "count", n)
			}
			// 离职凭据回收：该用户加入的每个团队里，其创建的 enroll token 与
			// 邀请一并撤销（设计 §4：账号禁用同成员移除）。
			teams, err := s.ListTeamsForUser(r.Context(), uid)
			if err != nil {
				log.Warn("list teams for disable cleanup", "user_id", uid, "err", err)
			}
			for _, t := range teams {
				if n, err := s.DeleteTokensCreatedBy(r.Context(), t.ID, uid); err != nil {
					log.Warn("revoke enroll tokens on disable", "team_id", t.ID, "user_id", uid, "err", err)
				} else if n > 0 {
					log.Info("enroll tokens revoked on disable", "team_id", t.ID, "user_id", uid, "count", n)
				}
				if _, err := s.DeleteTeamInvitesCreatedBy(r.Context(), t.ID, uid); err != nil {
					log.Warn("revoke invites on disable", "team_id", t.ID, "user_id", uid, "err", err)
				}
			}
		}
		action := "user.enable"
		if *req.Disabled {
			action = "user.disable"
		}
		a.audit(r, team.ID, action, fmt.Sprintf("user:%d", uid), nil)
		log.Info("private user disabled flag changed", "actor", userOf(r), "user_id", uid, "disabled", *req.Disabled)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
}

// —— 权限辅助 ——

var roleRank = map[store.TeamRole]int{
	store.RoleViewer:   1,
	store.RoleOperator: 2,
	store.RoleAdmin:    3,
	store.RoleOwner:    4,
}

func roleAtLeast(r, min store.TeamRole) bool {
	return roleRank[r] >= roleRank[min]
}

// requireActiveRole 校验当前会话在其 active_team 的角色。
func requireActiveRole(w http.ResponseWriter, r *http.Request, min store.TeamRole) (sessionInfo, bool) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionInfo{}, false
	}
	if !roleAtLeast(si.Session.Role, min) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "forbidden",
			"message": "当前团队角色无权执行该操作",
		})
		return sessionInfo{}, false
	}
	return si, true
}

// teamAccess 按路径团队解析成员关系（跨团队一律 404，不泄露存在性）。
func (a *authState) teamAccess(w http.ResponseWriter, r *http.Request, min store.TeamRole) (store.Team, store.TeamMember, sessionInfo, bool) {
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return store.Team{}, store.TeamMember{}, sessionInfo{}, false
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return store.Team{}, store.TeamMember{}, sessionInfo{}, false
	}
	team, err := a.store.GetTeam(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return store.Team{}, store.TeamMember{}, sessionInfo{}, false
	}
	member, err := a.store.GetTeamMember(r.Context(), id, si.User.ID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return store.Team{}, store.TeamMember{}, sessionInfo{}, false
	}
	// 停用团队：任何团队作用域端点一律 403 team_suspended（成员校验在前，
	// 非成员仍为 404，不泄露团队存在性/停用状态）。平台端点不走本辅助函数。
	if team.Suspended() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "team_suspended",
			"message": "团队已被停用，请联系平台管理员",
		})
		return store.Team{}, store.TeamMember{}, sessionInfo{}, false
	}
	if !roleAtLeast(member.Role, min) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "forbidden",
			"message": "当前团队角色无权执行该操作",
		})
		return store.Team{}, store.TeamMember{}, sessionInfo{}, false
	}
	return team, member, si, true
}

// privateOwner 限定 private 模式 + active_team owner；saas 一律 404。
func (a *authState) privateOwner(w http.ResponseWriter, r *http.Request) (sessionInfo, store.Team, bool) {
	if a.mode != ModePrivate {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return sessionInfo{}, store.Team{}, false
	}
	si, ok := sessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionInfo{}, store.Team{}, false
	}
	if si.Session.Role != store.RoleOwner {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden", "message": "仅主管理员可管理用户"})
		return sessionInfo{}, store.Team{}, false
	}
	return si, si.Team, true
}
