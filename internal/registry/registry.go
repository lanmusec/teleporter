package registry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	ma "github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/internal/config"
	"github.com/lanmusec/teleporter/internal/metrics"
	"github.com/lanmusec/teleporter/internal/p2p"
	"github.com/lanmusec/teleporter/internal/registry/httpapi"
	"github.com/lanmusec/teleporter/internal/registry/server"
	"github.com/lanmusec/teleporter/internal/registry/sharedstate"
	"github.com/lanmusec/teleporter/internal/registry/store"
	"github.com/lanmusec/teleporter/internal/vnet"
)

type StoreConfig struct {
	DSN string `yaml:"dsn"`
}

// SMTPConfig 是邮件发送配置（saas 注册/验证必需；未配置则关闭注册）。
type SMTPConfig struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	User string `yaml:"user"`
	Pass string `yaml:"pass"`
	From string `yaml:"from"`
}

// RelayConfig 是 saas 部署的中继首启种子（仅当配置行缺失或仍为迁移预置
// 默认 source=default 时写入一次）；此后 DB/平台 API 为唯一权威，
// 重启/配置变更不覆盖。
type RelayConfig struct {
	Region             string `yaml:"region"`
	MaxReservations    uint32 `yaml:"max_reservations"`
	CircuitDurationSec uint32 `yaml:"circuit_duration_sec"`
	CircuitDataBytes   uint64 `yaml:"circuit_data_bytes"`
}

// OIDCConfig 是 OIDC 登录配置（可选；saas 与 private 均可启用）。
// AutoProvision 为 nil 时默认：saas=true、private=false（由 httpapi 解析）。
type OIDCConfig struct {
	Enabled       bool     `yaml:"enabled"`
	Issuer        string   `yaml:"issuer"`
	ClientID      string   `yaml:"client_id"`
	ClientSecret  string   `yaml:"client_secret"`
	RedirectURL   string   `yaml:"redirect_url"`
	Scopes        []string `yaml:"scopes"`
	Label         string   `yaml:"label"`
	AutoProvision *bool    `yaml:"auto_provision"`
	DefaultRole   string   `yaml:"default_role"`
}

type Config struct {
	Listen            []string        `yaml:"listen"`
	IdentityKey       string          `yaml:"identity_key"`
	PrivateNetworkKey string          `yaml:"private_network_key"`
	HTTPListen        string          `yaml:"http_listen"`
	MetricsListen     string          `yaml:"metrics_listen"`
	LeaseTTL          config.Duration `yaml:"lease_ttl"`
	VnetSpace         string          `yaml:"vnet_space"`
	// VnetPlacementPrefix 是新网络自动分配的独立虚拟地址块掩码（默认 /20）；
	// 必须不短于 vnet_space 掩码且 <= /30。
	VnetPlacementPrefix int         `yaml:"vnet_placement_prefix"`
	EnrollEndpoints     []string    `yaml:"enroll_endpoints"`
	Store               StoreConfig `yaml:"store"`
	Log                 config.Log  `yaml:"log"`

	// T1 部署模式与首启种子。deployment_mode 默认 private。
	DeploymentMode string      `yaml:"deployment_mode"`
	PublicBaseURL  string      `yaml:"public_base_url"`
	AdminEmail     string      `yaml:"admin_email"`
	SMTP           SMTPConfig  `yaml:"smtp"`
	RelayConfig    RelayConfig `yaml:"relay_config"`
	OIDC           OIDCConfig  `yaml:"oidc"`

	AdminUser         string `yaml:"admin_user"`
	AdminPassword     string `yaml:"admin_password"`
	AdminPasswordHash string `yaml:"admin_password_hash"`
	AdminCookieSecure bool   `yaml:"admin_cookie_secure"`

	// PlatformAdminUsers 仅在 users 表为空的首启（admin bootstrap 之后）种子为
	// 平台管理员。存量部署永远忽略该配置（平台权限以 DB/CLI 为权威）。
	PlatformAdminUsers []string `yaml:"platform_admin_users"`

	// PlatformStepUpSecret 是平台 step-up 签名 Cookie 的 HMAC 共享密钥
	// （hex 或 base64，至少 16 字节）。HA 部署必须所有实例配置相同值；
	// 留空时每实例随机生成（写入告警，仅适合单实例）。
	PlatformStepUpSecret string `yaml:"platform_stepup_secret"`

	// SessionBackend 会话/限流/OIDC flow 后端：memory（默认，单实例）或
	// redis（HA）。redis 时 Redis.Addr 必填并在启动时 PING（fail-closed）。
	SessionBackend string                  `yaml:"session_backend"`
	Redis          sharedstate.RedisConfig `yaml:"redis"`
}

type file struct {
	Olreg Config `yaml:"olreg"`
}

// 未验证账号保留期与清理周期（设计 §8：默认 7 天）。
const (
	unverifiedUserTTL     = 7 * 24 * time.Hour
	unverifiedCleanupTick = 24 * time.Hour
)

func DefaultConfig() *Config {
	return &Config{
		Listen:     []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		HTTPListen: "127.0.0.1:8090",
		LeaseTTL:   config.Duration(60 * time.Second),
		VnetSpace:  "10.240.0.0/12",

		VnetPlacementPrefix: 20,
		DeploymentMode:      "private",
		AdminUser:           "admin",
		Log:                 config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Olreg: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Olreg, nil
}

func (c *Config) Validate() error {
	if len(c.Listen) == 0 {
		return errors.New("listen: at least one multiaddr is required")
	}
	if c.IdentityKey == "" {
		return errors.New("identity_key: required")
	}
	if c.HTTPListen == "" {
		return errors.New("http_listen: required")
	}
	if c.LeaseTTL.D() <= 0 {
		return errors.New("lease_ttl: must be positive")
	}
	pool, err := vnet.ParsePool(c.VnetSpace)
	if err != nil {
		return fmt.Errorf("vnet_space: %w", err)
	}
	if c.VnetPlacementPrefix == 0 {
		c.VnetPlacementPrefix = 20
	}
	spaceMask := vnet.MaskSize(pool.CIDR())
	if c.VnetPlacementPrefix < spaceMask || c.VnetPlacementPrefix > 30 {
		return fmt.Errorf("vnet_placement_prefix: must be in [%d, 30] (vnet_space %s)", spaceMask, c.VnetSpace)
	}
	for _, ep := range c.EnrollEndpoints {
		if _, err := ma.NewMultiaddr(ep); err != nil {
			return fmt.Errorf("enroll_endpoints: invalid multiaddr %q: %w", ep, err)
		}
	}
	if c.AdminPasswordHash != "" {
		if _, err := bcrypt.Cost([]byte(c.AdminPasswordHash)); err != nil {
			return fmt.Errorf("admin_password_hash: %w", err)
		}
	} else if len(c.AdminPassword) > 72 {
		return errors.New("admin_password: exceeds bcrypt 72-byte limit; use admin_password_hash")
	}
	if err := c.validateDeployment(); err != nil {
		return err
	}
	if err := c.validateOIDC(); err != nil {
		return err
	}
	if strings.TrimSpace(c.PlatformStepUpSecret) != "" {
		if _, err := httpapi.ParsePlatformStepUpSecret(c.PlatformStepUpSecret); err != nil {
			return err
		}
	}
	return c.validateSessionBackend()
}

// sessionBackend 返回生效的共享状态后端（空 = memory）。
func (c *Config) sessionBackend() string {
	switch strings.TrimSpace(c.SessionBackend) {
	case "", httpapi.SessionBackendMemory:
		return httpapi.SessionBackendMemory
	case httpapi.SessionBackendRedis:
		return httpapi.SessionBackendRedis
	default:
		return c.SessionBackend
	}
}

// validateSessionBackend 校验会话共享后端：redis 必须配置 addr；TLS 布尔
// 开关无需额外字段。memory 为默认（private 单实例）。
func (c *Config) validateSessionBackend() error {
	switch c.sessionBackend() {
	case httpapi.SessionBackendMemory:
		return nil
	case httpapi.SessionBackendRedis:
		if strings.TrimSpace(c.Redis.Addr) == "" {
			return errors.New("redis.addr: required when session_backend=redis")
		}
		host, port, err := net.SplitHostPort(c.Redis.Addr)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("redis.addr: must be host:port, got %q", c.Redis.Addr)
		}
		if c.Redis.DB < 0 {
			return errors.New("redis.db: must be >= 0")
		}
		return nil
	default:
		return fmt.Errorf("session_backend: must be %q or %q, got %q",
			httpapi.SessionBackendMemory, httpapi.SessionBackendRedis, c.SessionBackend)
	}
}

// validateOIDC 校验启用 OIDC 时的必填项与取值；未启用时忽略其余字段。
func (c *Config) validateOIDC() error {
	o := c.OIDC
	if !o.Enabled {
		return nil
	}
	if o.Issuer == "" {
		return errors.New("oidc.issuer: required")
	}
	if o.ClientID == "" {
		return errors.New("oidc.client_id: required")
	}
	if o.ClientSecret == "" {
		return errors.New("oidc.client_secret: required")
	}
	if o.RedirectURL == "" {
		return errors.New("oidc.redirect_url: required")
	}
	issuer, err := url.Parse(strings.TrimSpace(o.Issuer))
	if err != nil || !validOIDCURL(issuer) {
		return errors.New("oidc.issuer: must be an https URL (http only allowed for loopback hosts)")
	}
	redirect, err := url.Parse(strings.TrimSpace(o.RedirectURL))
	if err != nil || !validOIDCURL(redirect) {
		return errors.New("oidc.redirect_url: must be an https URL (http only allowed for loopback hosts)")
	}
	for _, sc := range o.Scopes {
		if strings.TrimSpace(sc) == "" {
			return errors.New("oidc.scopes: empty scope")
		}
	}
	switch o.DefaultRole {
	case "", "admin", "operator", "viewer":
	default:
		return errors.New("oidc.default_role: must be admin, operator or viewer")
	}
	return nil
}

// validOIDCURL 报告 OIDC 端点 URL 是否可接受：必须 https；http 仅允许回环
// 主机（127.0.0.1/localhost/[::1]），用于开发/测试。
func validOIDCURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		switch u.Hostname() {
		case "127.0.0.1", "localhost", "::1":
			return true
		}
	}
	return false
}

func (c *Config) validateDeployment() error {
	mode := strings.TrimSpace(c.DeploymentMode)
	if mode == "" {
		mode = "private"
	}
	switch mode {
	case "private", "saas":
	default:
		return fmt.Errorf("deployment_mode: must be \"private\" or \"saas\", got %q", c.DeploymentMode)
	}
	if c.AdminEmail != "" {
		addr, err := mail.ParseAddress(strings.ToLower(strings.TrimSpace(c.AdminEmail)))
		if err != nil || !strings.EqualFold(addr.Address, strings.ToLower(strings.TrimSpace(c.AdminEmail))) {
			return errors.New("admin_email: invalid email")
		}
	}
	// SMTP 完整性：任一字段出现即要求 host/port/from 齐全（fail-closed）。
	smtpAny := c.SMTP.Host != "" || c.SMTP.Port != 0 || c.SMTP.User != "" || c.SMTP.Pass != "" || c.SMTP.From != ""
	if smtpAny {
		if c.SMTP.Host == "" || c.SMTP.Port <= 0 || c.SMTP.Port > 65535 || c.SMTP.From == "" {
			return errors.New("smtp: host, port (1–65535) and from are required when mail is configured")
		}
		from := strings.TrimSpace(c.SMTP.From)
		if addr, err := mail.ParseAddress(from); err != nil || !strings.EqualFold(addr.Address, from) {
			return errors.New("smtp.from: invalid email (plain address required)")
		}
	}
	base := strings.TrimSpace(c.PublicBaseURL)
	if base != "" {
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("public_base_url: must be an absolute http(s) URL")
		}
	}
	// saas 启用邮件时 public_base_url 必填且必须为 https（邮件链接基址）。
	if mode == "saas" && smtpAny {
		if base == "" {
			return errors.New("public_base_url: required when smtp is configured in saas mode")
		}
		if !strings.HasPrefix(strings.ToLower(base), "https://") {
			return errors.New("public_base_url: must use https when mail is enabled in saas mode")
		}
	}
	// relay_config 为 saas 权威配置；出现任一字段即要求完整有效。
	rc := c.RelayConfig
	if rc.Region != "" || rc.MaxReservations != 0 || rc.CircuitDurationSec != 0 || rc.CircuitDataBytes != 0 {
		if mode != "saas" {
			return errors.New("relay_config: only valid in saas mode (private uses store/API)")
		}
		if rc.Region == "" {
			return errors.New("relay_config.region: required")
		}
		if rc.MaxReservations == 0 || rc.CircuitDurationSec == 0 || rc.CircuitDataBytes == 0 {
			return errors.New("relay_config: max_reservations, circuit_duration_sec and circuit_data_bytes must be positive")
		}
	}
	// private 必须能提供管理员密码来源（config 或 meta 运行时 hash）；meta 无法在
	// 配置校验阶段读取，由首启 bootstrap 在连接 store 后强制校验。
	return nil
}

func (c *Config) deploymentMode() string {
	if strings.TrimSpace(c.DeploymentMode) == "" {
		return "private"
	}
	return c.DeploymentMode
}

func Run(ctx context.Context, cfg *Config, log *slog.Logger, connect []string) error {
	pool, err := vnet.ParsePool(cfg.VnetSpace)
	if err != nil {
		return err
	}

	var st store.Store
	if cfg.Store.DSN == "" {
		log.Warn("store.dsn is empty: using in-memory store (dev only)")
		st = store.NewMem()
	} else {
		pg, err := store.NewPostgres(ctx, cfg.Store.DSN)
		if err != nil {
			return fmt.Errorf("postgres store: %w", err)
		}
		st = pg
		log.Info("postgres store ready")
	}
	defer st.Close()

	// 首启 bootstrap 与启动不变量在任何对外服务之前完成（fail-closed）。
	if err := bootstrap(ctx, st, cfg, log); err != nil {
		return err
	}
	if err := validateStartupState(ctx, st, cfg); err != nil {
		return err
	}
	if err := seedRelayConfig(ctx, st, cfg, log); err != nil {
		return err
	}
	// 后台清理超期未验证账号（启动即执行一次，此后每日；失败不阻断服务）。
	// 多实例通过共享锁保证同一时刻只有一个实例执行（Redis SET NX EX；
	// 无 Redis 时 Postgres 回退 advisory lock；内存存储单实例无需锁）。
	cleanupLock, err := newCleanupLock(ctx, cfg, st, log)
	if err != nil {
		return fmt.Errorf("cleanup lock: %w", err)
	}
	go runUnverifiedCleanup(ctx, st, cleanupLock, log)
	// T4-D 审计 outbox 分发器：每 5s 将关键操作串行追链（失败重试/多实例安全）。
	go runAuditOutboxDispatcher(ctx, st, log)

	node, err := p2p.New(p2p.Options{
		IdentityKeyPath:   cfg.IdentityKey,
		ListenAddrs:       cfg.Listen,
		PrivateNetworkKey: cfg.PrivateNetworkKey,
		Logger:            log,
	})
	if err != nil {
		return err
	}
	defer node.Close()

	log.Info("olreg host ready", "peer_id", node.Host.ID().String(), "addrs", node.AddrStrings())

	if err := node.DialAndPing(ctx, log, connect); err != nil {
		return err
	}

	var metricsReg *prometheus.Registry
	if cfg.MetricsListen != "" {
		metricsReg = metrics.NewRegistry()
	}

	// Metrics 是接口字段：仅在确有 registry 时传入（typed-nil 会被判为非 nil 而 panic）
	opts := server.Options{
		Host:      node.Host,
		Store:     st,
		TTL:       cfg.LeaseTTL.D(),
		VnetSpace: pool,
		Log:       log,
	}
	if metricsReg != nil {
		opts.Metrics = metricsReg
	}
	srv, err := server.New(opts)
	if err != nil {
		return err
	}
	if metricsReg != nil {
		go metrics.Serve(ctx, cfg.MetricsListen, metricsReg, log)
	}
	srv.Start()
	go srv.Run(ctx)
	log.Info("registry protocol serving",
		"lease_ttl", cfg.LeaseTTL.D().String(),
		"vnet_space", pool.CIDR().String(),
		"deployment_mode", cfg.deploymentMode(),
	)

	handler, err := httpapi.Handler(httpapi.Options{
		Store: st,
		Log:   log,
		Auth: httpapi.AuthConfig{
			Mode:                 httpapi.DeploymentMode(cfg.deploymentMode()),
			PublicBaseURL:        cfg.PublicBaseURL,
			CookieSecure:         cfg.AdminCookieSecure,
			PlatformStepUpSecret: cfg.PlatformStepUpSecret,
			SessionBackend:       cfg.sessionBackend(),
			Redis:                cfg.Redis,
			SMTP: httpapi.SMTPConfig{
				Host: cfg.SMTP.Host,
				Port: cfg.SMTP.Port,
				User: cfg.SMTP.User,
				Pass: cfg.SMTP.Pass,
				From: cfg.SMTP.From,
			},
			OIDC: &httpapi.OIDCConfig{
				Enabled:       cfg.OIDC.Enabled,
				Issuer:        cfg.OIDC.Issuer,
				ClientID:      cfg.OIDC.ClientID,
				ClientSecret:  cfg.OIDC.ClientSecret,
				RedirectURL:   cfg.OIDC.RedirectURL,
				Scopes:        cfg.OIDC.Scopes,
				Label:         cfg.OIDC.Label,
				AutoProvision: cfg.OIDC.AutoProvision,
				DefaultRole:   store.TeamRole(cfg.OIDC.DefaultRole),
			},
		},
		PeerID:              node.Host.ID().String(),
		EnrollEndpoints:     cfg.EnrollEndpoints,
		VnetSpace:           pool,
		VnetPlacementPrefix: cfg.VnetPlacementPrefix,
	})
	if err != nil {
		return fmt.Errorf("http api: %w", err)
	}
	httpSrv := &http.Server{Addr: cfg.HTTPListen, Handler: handler}
	httpErr := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErr <- err
		}
	}()
	log.Info("admin http api listening", "addr", cfg.HTTPListen)

	select {
	case <-ctx.Done():
	case err := <-httpErr:
		return fmt.Errorf("http api: %w", err)
	}

	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(sctx); err != nil {
		log.Warn("http api shutdown", "err", err)
	}
	log.Info("olreg shutting down")
	return nil
}

// —— 审计 outbox 分发 ——

const auditOutboxInterval = 5 * time.Second

// runAuditOutboxDispatcher 每 5s 处理一批 pending outbox；启动即执行一次追赶。
// 处理为逐行原子事务（链化 + 标记 processed），多实例由 SKIP LOCKED/链头锁
// 串行化。ctx 取消即优雅退出。
func runAuditOutboxDispatcher(ctx context.Context, st store.Store, log *slog.Logger) {
	dispatch := func() {
		n, err := st.ProcessAuditOutbox(ctx, 100)
		if n > 0 {
			log.Info("audit outbox dispatched", "processed", n)
		}
		if err != nil {
			log.Warn("audit outbox dispatch failed", "processed", n, "err", err)
		}
	}
	dispatch()
	t := time.NewTicker(auditOutboxInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			dispatch()
		}
	}
}

// —— 未验证账号清理 ——

const (
	unverifiedCleanupLockName = "cleanup-unverified"
	unverifiedCleanupLockTTL  = 10 * time.Minute
	// unverifiedCleanupAdvisoryKey 是 PG advisory lock 常量（任意固定值）。
	unverifiedCleanupAdvisoryKey int64 = 0x6f6c636c6e7570 // "olclnup"
)

// newCleanupLock 选择清理互斥：redis 后端用 SET NX EX（跨实例）；Postgres
// 存储回退 session advisory lock；内存存储为单实例，无需加锁。
func newCleanupLock(ctx context.Context, cfg *Config, st store.Store, log *slog.Logger) (sharedstate.Lock, error) {
	if cfg.sessionBackend() == httpapi.SessionBackendRedis {
		client, err := sharedstate.NewRedisClient(ctx, cfg.Redis)
		if err != nil {
			return nil, err
		}
		return sharedstate.NewRedisLock(client, unverifiedCleanupLockName, unverifiedCleanupLockTTL)
	}
	if pg, ok := st.(*store.Postgres); ok {
		log.Info("unverified cleanup serialized by postgres advisory lock")
		return &pgAdvisoryLock{pg: pg, key: unverifiedCleanupAdvisoryKey}, nil
	}
	return sharedstate.NoopLock{}, nil
}

// pgAdvisoryLock 把 Postgres 会话级 advisory lock 适配为 sharedstate.Lock。
// 持锁连接在 Unlock 时释放（连接关闭也会释放）。
type pgAdvisoryLock struct {
	pg      *store.Postgres
	key     int64
	release func(context.Context) error
}

func (l *pgAdvisoryLock) TryLock(ctx context.Context) (bool, error) {
	ok, release, err := l.pg.TryAdvisoryLock(ctx, l.key)
	if err != nil || !ok {
		return false, err
	}
	l.release = release
	return true, nil
}

func (l *pgAdvisoryLock) Unlock(ctx context.Context) error {
	if l.release == nil {
		return nil
	}
	release := l.release
	l.release = nil
	return release(ctx)
}

// cleanupUnverifiedUsers 删除超过保留期仍未验证邮箱的账号（含个人团队与
// 未用令牌；仍为非个人团队 owner 的用户由 store 跳过）。返回删除数量。
func cleanupUnverifiedUsers(ctx context.Context, st store.Store, log *slog.Logger) (int, error) {
	n, err := st.DeleteUnverifiedUsersBefore(ctx, time.Now().UTC().Add(-unverifiedUserTTL))
	if err != nil {
		log.Error("cleanup unverified users failed", "err", err)
		return 0, err
	}
	log.Info("unverified users cleaned", "count", n)
	return n, nil
}

// runUnverifiedCleanup 启动即清理一次，之后每日执行，随 ctx 退出。每轮先
// 获取跨实例锁，未获得则跳过（其他实例正在执行）；清理幂等。
func runUnverifiedCleanup(ctx context.Context, st store.Store, lock sharedstate.Lock, log *slog.Logger) {
	runOnce := func() {
		ok, err := lock.TryLock(ctx)
		if err != nil {
			log.Error("unverified cleanup lock failed", "err", err)
			return
		}
		if !ok {
			log.Debug("unverified cleanup skipped: lock held by another instance")
			return
		}
		defer func() {
			uctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := lock.Unlock(uctx); err != nil {
				log.Warn("unverified cleanup unlock failed", "err", err)
			}
		}()
		_, _ = cleanupUnverifiedUsers(ctx, st, log)
	}
	runOnce()
	t := time.NewTicker(unverifiedCleanupTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			runOnce()
		}
	}
}
