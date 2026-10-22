package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// bootstrap 在 users 表为空时创建首启管理员：
//
//	密码来源优先级：meta admin_password_hash（T1 遗留，仅供兼容；T2 已删除该列）>
//	config hash > config 明文。
//	用户 + 默认团队 + owner 成员关系由 store 在同一事务内创建。
//	private 无任何密码来源时拒绝启动；saas 可跳过（无平台管理员）。
//
// 所有失败信息带可执行的恢复提示（见 docs/user-auth-integration-design.md §8.1）。
func bootstrap(ctx context.Context, st store.Store, cfg *Config, log *slog.Logger) error {
	users, err := st.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap: list users: %w", err)
	}
	if len(users) > 0 {
		// 已初始化：不再读取/清理旧 meta hash（T2 迁移 0011 已删除该列）。
		return nil
	}
	// 仅在用户表为空（首启）时读取 T1 遗留 meta hash；store 对缺失列返回空串。
	metaHash, err := st.GetAdminPasswordHash(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap: read meta admin_password_hash: %w", err)
	}

	hash, err := initialAdminHash(ctx, cfg, metaHash, log)
	if err != nil {
		return err
	}
	if hash == "" {
		if cfg.deploymentMode() == "private" {
			return fmt.Errorf(`bootstrap: private deployment requires an admin password source (users table is empty).
Provide one of:
  - admin_password_hash (recommended) or admin_password in the tcenter config.
Recovery: run 'tcenter admin reset-password --user <username>' offline, then restart`)
		}
		log.Info("bootstrap skipped: no admin seed configured (saas)")
		return nil
	}

	adminUser := strings.TrimSpace(cfg.AdminUser)
	if adminUser == "" {
		adminUser = "admin"
	}
	adminEmail := strings.ToLower(strings.TrimSpace(cfg.AdminEmail))
	u := store.User{
		Username:           adminUser,
		Email:              adminEmail,
		PasswordHash:       hash,
		EmailVerified:      adminEmail != "", // 种子邮箱视为已验证（供 saas 邮件找回）
		MustChangePassword: false,
	}

	teams, err := st.ListTeams(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap: list teams: %w", err)
	}
	owners, err := st.ListTeamOwners(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap: list team owners: %w", err)
	}
	ownerSet := make(map[uint64]bool, len(owners))
	for _, o := range owners {
		ownerSet[o.TeamID] = true
	}

	var attach *store.Team
	switch cfg.deploymentMode() {
	case "private":
		if len(teams) > 1 {
			return fmt.Errorf("bootstrap: private deployment requires exactly one team, found %d. "+
				"Clean up extra teams or switch deployment_mode; owner recovery: tcenter admin ensure-owner --team <id> --user <id>", len(teams))
		}
		if len(teams) == 1 {
			attach = &teams[0]
		}
	case "saas":
		// 迁移可能已为存量网络创建 slug=default 的团队；优先归入该团队。
		for i := range teams {
			if teams[i].Slug == "default" {
				attach = &teams[i]
				break
			}
		}
		if attach == nil && len(teams) == 1 {
			attach = &teams[0]
		}
		if attach == nil && len(teams) > 1 {
			return fmt.Errorf("bootstrap: cannot choose a default team among %d existing teams; "+
				"run 'tcenter admin ensure-owner --team <id> --user <id>' for the intended team", len(teams))
		}
	}
	if attach != nil && ownerSet[attach.ID] {
		return fmt.Errorf("bootstrap: team %d already has an owner but users table is empty; "+
			"database is inconsistent, restore from backup or run 'tcenter admin ensure-owner --team %d --user <id>'", attach.ID, attach.ID)
	}

	var (
		userID, teamID uint64
		createdTeam    bool
	)
	if attach != nil {
		userID, err = st.CreateUserAsTeamOwner(ctx, u, attach.ID)
		teamID = attach.ID
		if err != nil {
			return fmt.Errorf("bootstrap: create admin user as owner of team %d: %w", attach.ID, err)
		}
	} else {
		team := store.Team{Slug: "default", Name: "默认团队", Kind: store.TeamOrg}
		userID, teamID, err = st.CreateUserWithTeamOwner(ctx, u, team)
		if err != nil {
			return fmt.Errorf("bootstrap: create admin user + default team: %w", err)
		}
		createdTeam = true
	}
	if err := st.SetAdminPasswordHash(ctx, ""); err != nil {
		return fmt.Errorf("bootstrap: clear meta admin_password_hash after bootstrap: %w", err)
	}
	// 平台管理员配置种子只在此处（users 表原本为空的首启）生效；存量部署由
	// CLI/平台 API 管理，重启不会重复授予。
	if err := seedPlatformAdmins(ctx, st, cfg.PlatformAdminUsers, userID, log); err != nil {
		return err
	}
	log.Info("bootstrap admin created",
		"user", u.Username, "user_id", userID, "team_id", teamID,
		"created_team", createdTeam, "email_verified", u.EmailVerified)
	return nil
}

// seedPlatformAdmins 把配置中的用户名授予平台管理员（首启专用）。未知/已禁用
// 用户跳过并告警，避免因可选种子配置阻断启动；已授予视为幂等成功。
func seedPlatformAdmins(ctx context.Context, st store.Store, names []string, grantedBy uint64, log *slog.Logger) error {
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		u, err := st.GetUserByUsernameOrEmail(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			log.Warn("platform_admin_users: user not found; skipped", "user", name)
			continue
		}
		if err != nil {
			return fmt.Errorf("bootstrap: resolve platform_admin_users %q: %w", name, err)
		}
		if err := st.AddPlatformAdmin(ctx, u.ID, grantedBy); err != nil {
			switch {
			case errors.Is(err, store.ErrExists):
				continue
			case errors.Is(err, store.ErrUserDisabled):
				log.Warn("platform_admin_users: user disabled; skipped", "user", name)
				continue
			default:
				return fmt.Errorf("bootstrap: grant platform admin %q: %w", name, err)
			}
		}
		log.Info("platform admin seeded from config", "user", u.Username, "user_id", u.ID)
	}
	return nil
}

// initialAdminHash 解析首启密码来源（meta > config hash > config 明文）。
func initialAdminHash(_ context.Context, cfg *Config, metaHash string, log *slog.Logger) (string, error) {
	if metaHash != "" {
		if _, err := bcrypt.Cost([]byte(metaHash)); err == nil {
			log.Info("bootstrap: using meta admin_password_hash")
			return metaHash, nil
		}
		log.Warn("bootstrap: meta admin_password_hash is invalid; falling back to config")
	}
	if cfg.AdminPasswordHash != "" {
		return cfg.AdminPasswordHash, nil
	}
	if cfg.AdminPassword != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(cfg.AdminPassword), bcrypt.DefaultCost)
		if err != nil {
			return "", fmt.Errorf("bootstrap: hash admin_password: %w", err)
		}
		return string(hash), nil
	}
	return "", nil
}

// validateStartupState 校验运行期主管理员不变量（saas/private 均执行）：
// 每个团队恰有 1 个 owner，且 owner 用户存在且未禁用；private 必须恰有 1 个团队。
func validateStartupState(ctx context.Context, st store.Store, cfg *Config) error {
	teams, err := st.ListTeams(ctx)
	if err != nil {
		return fmt.Errorf("startup check: list teams: %w", err)
	}
	owners, err := st.ListTeamOwners(ctx)
	if err != nil {
		return fmt.Errorf("startup check: list team owners: %w", err)
	}
	users, err := st.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("startup check: list users: %w", err)
	}
	userByID := make(map[uint64]store.User, len(users))
	for _, u := range users {
		userByID[u.ID] = u
	}
	ownersByTeam := make(map[uint64][]store.TeamMember)
	for _, o := range owners {
		ownersByTeam[o.TeamID] = append(ownersByTeam[o.TeamID], o)
	}
	for _, t := range teams {
		os := ownersByTeam[t.ID]
		switch len(os) {
		case 0:
			return fmt.Errorf("startup check: team %d (%q) has no owner. "+
				"Recover with: tcenter admin ensure-owner --team %d --user <user-id>", t.ID, t.Name, t.ID)
		case 1:
		default:
			return fmt.Errorf("startup check: team %d (%q) has %d owners (must be exactly 1); "+
				"fix ownership manually (unique index should make this impossible)", t.ID, t.Name, len(os))
		}
		owner := os[0]
		u, ok := userByID[owner.UserID]
		if !ok {
			return fmt.Errorf("startup check: team %d owner user %d does not exist; "+
				"run 'tcenter admin ensure-owner --team %d --user <user-id>'", t.ID, owner.UserID, t.ID)
		}
		if u.Disabled {
			return fmt.Errorf("startup check: team %d (%q) owner %q is disabled (owners must be enabled); "+
				"run 'tcenter admin ensure-owner --team %d --user %d' or re-enable the user", t.ID, t.Name, u.Username, t.ID, u.ID)
		}
	}
	if cfg.deploymentMode() == "private" && len(teams) != 1 {
		return fmt.Errorf("startup check: private deployment requires exactly one team, found %d. "+
			"Create/repair the default team or switch deployment_mode", len(teams))
	}
	return nil
}

// ValidateStartupState 是恢复 CLI 可复用的启动不变量校验入口。
func ValidateStartupState(ctx context.Context, st store.Store, cfg *Config) error {
	return validateStartupState(ctx, st, cfg)
}

// seedRelayConfig 在 saas 下把部署配置 relay_config 作为首启种子写入 store：
// 仅当配置行缺失或仍为迁移预置的系统默认（source=default）时写入一次；
// 之后 DB/平台 API 为唯一权威，重启不得覆盖。
func seedRelayConfig(ctx context.Context, st store.Store, cfg *Config, log *slog.Logger) error {
	if cfg.deploymentMode() != "saas" {
		return nil
	}
	rc := store.SystemDefaultRelayConfig()
	if cfg.RelayConfig.Region != "" {
		rc.Region = cfg.RelayConfig.Region
	}
	if cfg.RelayConfig.MaxReservations != 0 {
		rc.MaxReservations = cfg.RelayConfig.MaxReservations
	}
	if cfg.RelayConfig.CircuitDurationSec != 0 {
		rc.CircuitDurationSec = cfg.RelayConfig.CircuitDurationSec
	}
	if cfg.RelayConfig.CircuitDataBytes != 0 {
		rc.CircuitDataBytes = cfg.RelayConfig.CircuitDataBytes
	}
	created, err := st.EnsureRelayConfig(ctx, rc)
	if err != nil {
		return fmt.Errorf("seed relay_config: %w", err)
	}
	if created {
		log.Info("relay config seeded from deployment config", "region", rc.Region)
		return nil
	}
	cur, err := st.GetRelayConfig(ctx)
	if err != nil {
		return fmt.Errorf("seed relay_config: read existing: %w", err)
	}
	if cur != rc {
		log.Warn("relay_config already present in store; deployment config ignored (DB/platform API authoritative)",
			"store_region", cur.Region, "deployment_region", rc.Region)
	} else {
		log.Info("relay_config already present in store; deployment config ignored")
	}
	return nil
}
