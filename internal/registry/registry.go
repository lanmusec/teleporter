package registry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/bcrypt"

	"github.com/njarr/overlink/internal/config"
	"github.com/njarr/overlink/internal/metrics"
	"github.com/njarr/overlink/internal/p2p"
	"github.com/njarr/overlink/internal/registry/httpapi"
	"github.com/njarr/overlink/internal/registry/server"
	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/vnet"
)

type StoreConfig struct {
	DSN string `yaml:"dsn"`
}

type Config struct {
	Listen            []string        `yaml:"listen"`
	IdentityKey       string          `yaml:"identity_key"`
	PrivateNetworkKey string          `yaml:"private_network_key"`
	HTTPListen        string          `yaml:"http_listen"`
	MetricsListen     string          `yaml:"metrics_listen"`
	LeaseTTL          config.Duration `yaml:"lease_ttl"`
	VnetPool          string          `yaml:"vnet_pool"`
	Store             StoreConfig     `yaml:"store"`
	Log               config.Log      `yaml:"log"`

	AdminUser         string `yaml:"admin_user"`
	AdminPassword     string `yaml:"admin_password"`
	AdminPasswordHash string `yaml:"admin_password_hash"`
	AdminCookieSecure bool   `yaml:"admin_cookie_secure"`
}

type file struct {
	Olreg Config `yaml:"olreg"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen:     []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		HTTPListen: "127.0.0.1:8090",
		LeaseTTL:   config.Duration(60 * time.Second),
		VnetPool:   "10.240.0.0/12",
		AdminUser:  "admin",
		Log:        config.Log{Level: "info"},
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
	if _, err := vnet.ParsePool(c.VnetPool); err != nil {
		return fmt.Errorf("vnet_pool: %w", err)
	}
	if c.AdminPasswordHash != "" {
		if _, err := bcrypt.Cost([]byte(c.AdminPasswordHash)); err != nil {
			return fmt.Errorf("admin_password_hash: %w", err)
		}
	} else if len(c.AdminPassword) > 72 {
		return errors.New("admin_password: exceeds bcrypt 72-byte limit; use admin_password_hash")
	}
	return nil
}

func Run(ctx context.Context, cfg *Config, log *slog.Logger, connect []string) error {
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

	pool, err := vnet.ParsePool(cfg.VnetPool)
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

	var metricsReg *prometheus.Registry
	if cfg.MetricsListen != "" {
		metricsReg = metrics.NewRegistry()
	}

	// Metrics 是接口字段：仅在确有 registry 时传入（typed-nil 会被判为非 nil 而 panic）
	opts := server.Options{
		Host:  node.Host,
		Store: st,
		Pool:  pool,
		TTL:   cfg.LeaseTTL.D(),
		Log:   log,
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
		"vnet_pool", pool.CIDR().String(),
	)

	handler, err := httpapi.Handler(st, log, httpapi.AuthConfig{
		User:         cfg.AdminUser,
		Password:     cfg.AdminPassword,
		PasswordHash: cfg.AdminPasswordHash,
		CookieSecure: cfg.AdminCookieSecure,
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
