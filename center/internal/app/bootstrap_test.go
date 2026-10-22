package app

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/store"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestBootstrapPrivateCreatesAdminAndTeam(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	cfg := &Config{
		DeploymentMode: "private",
		AdminUser:      "root",
		AdminPassword:  "secret123",
		AdminEmail:     "Ops@Example.COM",
	}
	if err := bootstrap(ctx, st, cfg, testLogger()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	users, err := st.ListUsers(ctx)
	if err != nil || len(users) != 1 {
		t.Fatalf("users = %+v, %v", users, err)
	}
	u := users[0]
	if u.Username != "root" || u.Email != "ops@example.com" || !u.EmailVerified ||
		u.MustChangePassword || u.Disabled {
		t.Fatalf("admin = %+v", u)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("secret123")); err != nil {
		t.Fatalf("password hash: %v", err)
	}
	teams, err := st.ListTeams(ctx)
	if err != nil || len(teams) != 1 || teams[0].Kind != store.TeamOrg {
		t.Fatalf("teams = %+v, %v", teams, err)
	}
	members, err := st.ListTeamMembers(ctx, teams[0].ID)
	if err != nil || len(members) != 1 || members[0].Role != store.RoleOwner || members[0].UserID != u.ID {
		t.Fatalf("owner member = %+v, %v", members, err)
	}
	meta, _ := st.GetAdminPasswordHash(ctx)
	if meta != "" {
		t.Fatalf("meta admin_password_hash = %q, want cleared", meta)
	}
	if err := validateStartupState(ctx, st, cfg); err != nil {
		t.Fatalf("startup validation: %v", err)
	}
}

func TestBootstrapMetaHashPriority(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	metaHash, err := bcrypt.GenerateFromPassword([]byte("metapass123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAdminPasswordHash(ctx, string(metaHash)); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{DeploymentMode: "private", AdminUser: "admin", AdminPassword: "configpass123"}
	if err := bootstrap(ctx, st, cfg, testLogger()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	u, err := st.GetUserByUsernameOrEmail(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("metapass123")); err != nil {
		t.Fatalf("meta hash must win: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("configpass123")); err == nil {
		t.Fatal("config password must not be used when meta hash exists")
	}
	if meta, _ := st.GetAdminPasswordHash(ctx); meta != "" {
		t.Fatalf("meta hash not cleared: %q", meta)
	}
}

func TestBootstrapPrivateRequiresPassword(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	cfg := &Config{DeploymentMode: "private", AdminUser: "admin"}
	err := bootstrap(ctx, st, cfg, testLogger())
	if err == nil || !strings.Contains(err.Error(), "requires an admin password source") {
		t.Fatalf("bootstrap err = %v, want actionable password-source error", err)
	}
	if users, _ := st.ListUsers(ctx); len(users) != 0 {
		t.Fatalf("users must not be created on failure: %+v", users)
	}
}

func TestBootstrapSaaSWithoutSeed(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	cfg := &Config{DeploymentMode: "saas"}
	if err := bootstrap(ctx, st, cfg, testLogger()); err != nil {
		t.Fatalf("saas bootstrap without seed = %v, want nil", err)
	}
	if err := validateStartupState(ctx, st, cfg); err != nil {
		t.Fatalf("saas empty startup = %v", err)
	}
}

func TestBootstrapIdempotent(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	cfg := &Config{DeploymentMode: "private", AdminPassword: "secret123"}
	if err := bootstrap(ctx, st, cfg, testLogger()); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap(ctx, st, cfg, testLogger()); err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	users, _ := st.ListUsers(ctx)
	teams, _ := st.ListTeams(ctx)
	if len(users) != 1 || len(teams) != 1 {
		t.Fatalf("users=%d teams=%d, want 1/1", len(users), len(teams))
	}
}

func TestValidateStartupState(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	u := createTestUser(t, st, "owner")
	teamID, err := st.CreateTeamWithOwner(ctx, store.Team{Slug: "t1", Name: "T1"}, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	priv := &Config{DeploymentMode: "private"}
	if err := validateStartupState(ctx, st, priv); err != nil {
		t.Fatalf("healthy private startup = %v", err)
	}

	// owner 被禁用 → 拒绝启动。
	if err := st.SetUserDisabled(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	err = validateStartupState(ctx, st, priv)
	if err == nil || !strings.Contains(err.Error(), "is disabled") {
		t.Fatalf("disabled owner err = %v", err)
	}
	if err := st.SetUserDisabled(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}

	// private 多团队 → 拒绝启动。
	if _, err := st.CreateTeamWithOwner(ctx, store.Team{Slug: "t2", Name: "T2"}, u.ID); err != nil {
		t.Fatal(err)
	}
	err = validateStartupState(ctx, st, priv)
	if err == nil || !strings.Contains(err.Error(), "exactly one team") {
		t.Fatalf("multi-team private err = %v", err)
	}
	// saas 多团队允许。
	if err := validateStartupState(ctx, st, &Config{DeploymentMode: "saas"}); err != nil {
		t.Fatalf("saas multi-team = %v", err)
	}
	_ = teamID
}

func createTestUser(t *testing.T, st store.Store, name string) store.User {
	t.Helper()
	id, err := st.CreateUser(context.Background(), store.User{Username: name})
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.GetUserByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSeedRelayConfig(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	cfg := &Config{
		DeploymentMode: "saas",
		RelayConfig: RelayConfig{
			Region: "cn-east", MaxReservations: 8, CircuitDurationSec: 60, CircuitDataBytes: 1 << 20,
		},
	}
	if err := seedRelayConfig(ctx, st, cfg, testLogger()); err != nil {
		t.Fatal(err)
	}
	rc, err := st.GetRelayConfig(ctx)
	if err != nil || rc.Region != "cn-east" || rc.MaxReservations != 8 || rc.CircuitDurationSec != 60 || rc.CircuitDataBytes != 1<<20 {
		t.Fatalf("relay config = %+v, %v", rc, err)
	}

	// DB/平台修改后重启（再次 seed）不得覆盖；部署配置变更被忽略。
	platformCfg := store.RelayConfig{Region: "platform-set", MaxReservations: 12, CircuitDurationSec: 90, CircuitDataBytes: 2 << 20}
	if err := st.UpdateRelayConfig(ctx, platformCfg); err != nil {
		t.Fatal(err)
	}
	cfg.RelayConfig = RelayConfig{Region: "changed-deploy", MaxReservations: 3, CircuitDurationSec: 30, CircuitDataBytes: 1 << 10}
	if err := seedRelayConfig(ctx, st, cfg, testLogger()); err != nil {
		t.Fatal(err)
	}
	if rc, _ := st.GetRelayConfig(ctx); rc != platformCfg {
		t.Fatalf("restart overwrote relay config: %+v, want %+v", rc, platformCfg)
	}

	// private 不写入。
	priv := store.NewMem()
	if err := seedRelayConfig(ctx, priv, &Config{DeploymentMode: "private", RelayConfig: cfg.RelayConfig}, testLogger()); err != nil {
		t.Fatal(err)
	}
	if rc, _ := priv.GetRelayConfig(ctx); rc.Region != "default" {
		t.Fatalf("private relay config changed: %+v", rc)
	}
}

func TestConfigValidateDeployment(t *testing.T) {
	valid := func() *Config {
		c := DefaultConfig()
		c.IdentityKey = "/tmp/tcenter.key"
		return c
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("default private config = %v", err)
	}

	badMode := valid()
	badMode.DeploymentMode = "enterprise"
	if err := badMode.Validate(); err == nil {
		t.Fatal("invalid deployment_mode accepted")
	}

	// saas + SMTP：public_base_url 必填且必须 https。
	saas := valid()
	saas.DeploymentMode = "saas"
	saas.SMTP = SMTPConfig{Host: "smtp.example.com", Port: 587, From: "no-reply@example.com"}
	if err := saas.Validate(); err == nil {
		t.Fatal("saas smtp without public_base_url accepted")
	}
	saas.PublicBaseURL = "http://console.example.com"
	if err := saas.Validate(); err == nil {
		t.Fatal("saas smtp without https accepted")
	}
	saas.PublicBaseURL = "https://console.example.com"
	if err := saas.Validate(); err != nil {
		t.Fatalf("valid saas config = %v", err)
	}
	// SMTP 不完整。
	saas.SMTP.Port = 0
	if err := saas.Validate(); err == nil {
		t.Fatal("incomplete smtp accepted")
	}

	// relay_config 仅 saas。
	priv := valid()
	priv.RelayConfig = RelayConfig{Region: "x", MaxReservations: 1, CircuitDurationSec: 1, CircuitDataBytes: 1}
	if err := priv.Validate(); err == nil {
		t.Fatal("private relay_config accepted")
	}
}

// TestConfigValidateSessionBackend 校验 T4-C1 共享状态后端：默认 memory；
// redis 必须提供合法 host:port 且 db>=0。
func TestConfigValidateSessionBackend(t *testing.T) {
	valid := func() *Config {
		c := DefaultConfig()
		c.IdentityKey = "/tmp/tcenter.key"
		return c
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("default memory backend = %v", err)
	}
	redisCfg := valid()
	redisCfg.SessionBackend = "redis"
	if err := redisCfg.Validate(); err == nil {
		t.Fatal("redis backend without addr accepted")
	}
	redisCfg.Redis.Addr = "redis:6379"
	if err := redisCfg.Validate(); err != nil {
		t.Fatalf("valid redis backend = %v", err)
	}
	redisCfg.Redis.Addr = "redis-no-port"
	if err := redisCfg.Validate(); err == nil {
		t.Fatal("redis addr without port accepted")
	}
	redisCfg.Redis.Addr = "redis:6379"
	redisCfg.Redis.DB = -1
	if err := redisCfg.Validate(); err == nil {
		t.Fatal("negative redis db accepted")
	}
	bad := valid()
	bad.SessionBackend = "memcached"
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid session_backend accepted")
	}
}

// TestConfigValidateOIDC 校验 OIDC 必填项、绝对 URL 与 default_role。
func TestConfigValidateOIDC(t *testing.T) {
	valid := func() *Config {
		c := DefaultConfig()
		c.IdentityKey = "/tmp/tcenter.key"
		c.OIDC = OIDCConfig{
			Enabled:      true,
			Issuer:       "https://idp.example.com",
			ClientID:     "teleporter",
			ClientSecret: "secret",
			RedirectURL:  "https://console.example.com/v1/auth/oidc/callback",
		}
		return c
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("valid oidc config = %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"issuer":       func(c *Config) { c.OIDC.Issuer = "" },
		"client_id":    func(c *Config) { c.OIDC.ClientID = "" },
		"secret":       func(c *Config) { c.OIDC.ClientSecret = "" },
		"redirect":     func(c *Config) { c.OIDC.RedirectURL = "" },
		"issuer abs":   func(c *Config) { c.OIDC.Issuer = "idp.example.com" },
		"redirect rel": func(c *Config) { c.OIDC.RedirectURL = "/v1/auth/oidc/callback" },
		"issuer http":  func(c *Config) { c.OIDC.Issuer = "http://idp.example.com" },
		"redirect http": func(c *Config) {
			c.OIDC.RedirectURL = "http://console.example.com/v1/auth/oidc/callback"
		},
		"role":  func(c *Config) { c.OIDC.DefaultRole = "owner" },
		"scope": func(c *Config) { c.OIDC.Scopes = []string{""} },
	} {
		c := valid()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Fatalf("oidc %s invalid value accepted", name)
		}
	}
	// 公网 http 拒绝，但回环 http 允许（开发/测试）。
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]"} {
		c := valid()
		c.OIDC.Issuer = "http://" + host + ":8080"
		c.OIDC.RedirectURL = "http://" + host + ":8090/v1/auth/oidc/callback"
		if err := c.Validate(); err != nil {
			t.Fatalf("loopback http %s rejected: %v", host, err)
		}
	}
	// 未启用时不校验其余字段。
	disabled := valid()
	disabled.OIDC = OIDCConfig{Enabled: false, DefaultRole: "owner"}
	if err := disabled.Validate(); err != nil {
		t.Fatalf("disabled oidc config = %v", err)
	}
	// auto_provision 指针可显式关闭 saas 默认。
	no := false
	c := valid()
	c.DeploymentMode = "saas"
	c.OIDC.AutoProvision = &no
	c.OIDC.DefaultRole = "operator"
	if err := c.Validate(); err != nil {
		t.Fatalf("saas oidc config = %v", err)
	}
	if c.OIDC.AutoProvision == nil || *c.OIDC.AutoProvision {
		t.Fatal("auto_provision pointer not preserved")
	}
}

func TestLoadFileDeploymentConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tcenter.yaml")
	yml := `tcenter:
  identity_key: /tmp/tcenter.key
  deployment_mode: saas
  public_base_url: https://console.example.com
  admin_email: Ops@Example.COM
  smtp:
    host: smtp.example.com
    port: 587
    user: no-reply@example.com
    pass: secret
    from: no-reply@example.com
  relay_config:
    region: cn-east
    max_reservations: 10
    circuit_duration_sec: 30
    circuit_data_bytes: 1024
  oidc:
    enabled: true
    issuer: https://idp.example.com
    client_id: teleporter
    client_secret: secret
    redirect_url: https://console.example.com/v1/auth/oidc/callback
    scopes: [openid, email, profile]
    label: 企业登录
    auto_provision: false
    default_role: operator
`
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.DeploymentMode != "saas" || cfg.PublicBaseURL != "https://console.example.com" ||
		cfg.AdminEmail != "Ops@Example.COM" || cfg.SMTP.Host != "smtp.example.com" ||
		cfg.SMTP.Port != 587 || cfg.SMTP.From != "no-reply@example.com" ||
		cfg.RelayConfig.Region != "cn-east" || cfg.RelayConfig.MaxReservations != 10 {
		t.Fatalf("loaded config = %+v (smtp %+v relay %+v)", cfg, cfg.SMTP, cfg.RelayConfig)
	}
	if !cfg.OIDC.Enabled || cfg.OIDC.Issuer != "https://idp.example.com" || cfg.OIDC.ClientID != "teleporter" ||
		cfg.OIDC.RedirectURL != "https://console.example.com/v1/auth/oidc/callback" ||
		cfg.OIDC.Label != "企业登录" || cfg.OIDC.DefaultRole != "operator" ||
		cfg.OIDC.AutoProvision == nil || *cfg.OIDC.AutoProvision ||
		len(cfg.OIDC.Scopes) != 3 {
		t.Fatalf("loaded oidc config = %+v", cfg.OIDC)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

// TestBootstrapPlatformAdminSeed 平台管理员配置只在 users 表为空的首启种子；
// 存量部署（已有用户）重启不重复授予，忽略配置变更。
func TestBootstrapPlatformAdminSeed(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	cfg := &Config{
		DeploymentMode:     "saas",
		AdminUser:          "root",
		AdminPassword:      "secret123",
		PlatformAdminUsers: []string{"root", "ghost"},
	}
	if err := bootstrap(ctx, st, cfg, testLogger()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	u, err := st.GetUserByUsernameOrEmail(ctx, "root")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.IsPlatformAdmin(ctx, u.ID); err != nil || !ok {
		t.Fatalf("seeded platform admin = %v, %v", ok, err)
	}
	admins, _ := st.ListPlatformAdmins(ctx)
	if len(admins) != 1 || admins[0].UserID != u.ID || admins[0].GrantedBy != u.ID {
		t.Fatalf("admins = %+v", admins)
	}

	// 存量部署：bootstrap 提前返回，不再读取 platform_admin_users。
	otherID, err := st.CreateUser(ctx, store.User{Username: "other-admin", Email: "other@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddPlatformAdmin(ctx, otherID, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.RemovePlatformAdmin(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	cfg2 := &Config{DeploymentMode: "saas", PlatformAdminUsers: []string{"root"}}
	if err := bootstrap(ctx, st, cfg2, testLogger()); err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	if ok, _ := st.IsPlatformAdmin(ctx, u.ID); ok {
		t.Fatal("platform_admin_users re-granted on existing deployment")
	}
	if admins, _ := st.ListPlatformAdmins(ctx); len(admins) != 1 || admins[0].UserID != otherID {
		t.Fatalf("platform admins changed on restart: %+v", admins)
	}
}
