package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/clientapi"
	"github.com/lanmusec/teleporter/center/internal/httpapi"
	"github.com/lanmusec/teleporter/center/internal/overlay"
	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/server"
	"github.com/lanmusec/teleporter/center/internal/sharedstate"
	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/config"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/metrics"
	"github.com/lanmusec/teleporter/shared/p2p"
)

type StoreConfig struct {
	DSN string `yaml:"dsn"`
}

type OverlayConfig struct {
	Pool          string          `yaml:"pool"`
	ClientPool    string          `yaml:"client_pool"`
	NetworkPool   string          `yaml:"network_pool"`
	Reserved      []string        `yaml:"reserved"`
	RenewInterval config.Duration `yaml:"renew_interval"`
	// LeaseTTL is the reclaim time for a client overlay binding without
	// heartbeats; the sweeper runs every min(TTL/3, 10s). Defaults to 3x renew.
	LeaseTTL config.Duration `yaml:"lease_ttl"`
	// GatewayLeaseTTL is the reclaim time for a gateway site without
	// registration/sync; the sweeper runs every min(TTL/3, 10s). Defaults to 90s.
	GatewayLeaseTTL config.Duration `yaml:"gateway_lease_ttl"`
	// AccessGrantRealAccess lets the center recommend the real address of an
	// access grant. Defaults to true; when false, all access grants are forced
	// back to the virtual-address path.
	AccessGrantRealAccess bool `yaml:"access_grant_real_access"`
}

type Config struct {
	Listen            []string        `yaml:"listen"`
	IdentityKey       string          `yaml:"identity_key"`
	PrivateNetworkKey string          `yaml:"private_network_key"`
	HTTPListen        string          `yaml:"http_listen"`
	MetricsListen     string          `yaml:"metrics_listen"`
	LeaseTTL          config.Duration `yaml:"lease_ttl"`
	EnrollEndpoints   []string        `yaml:"enroll_endpoints"`
	Store             StoreConfig     `yaml:"store"`
	Log               config.Log      `yaml:"log"`
	Overlay           OverlayConfig   `yaml:"overlay"`

	AdminUser         string `yaml:"admin_user"`
	AdminPassword     string `yaml:"admin_password"`
	AdminPasswordHash string `yaml:"admin_password_hash"`
	AdminCookieSecure bool   `yaml:"admin_cookie_secure"`

	// SessionBackend is the session/rate-limit backend: memory (default,
	// single-instance) or redis (HA). With redis, Redis.Addr is required and
	// PINGed at startup (fail-closed).
	SessionBackend string                  `yaml:"session_backend"`
	Redis          sharedstate.RedisConfig `yaml:"redis"`
}

type file struct {
	Tcenter Config `yaml:"tcenter"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen:     []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		HTTPListen: "127.0.0.1:8090",
		LeaseTTL:   config.Duration(60 * time.Second),
		AdminUser:  "admin",
		Log:        config.Log{Level: "info"},
		Overlay: OverlayConfig{
			Pool:                  "10.240.0.0/12",
			ClientPool:            "10.240.0.0/16",
			NetworkPool:           "10.241.0.0/16",
			Reserved:              []string{"10.240.255.0/24"},
			RenewInterval:         config.Duration(30 * time.Second),
			LeaseTTL:              config.Duration(90 * time.Second),
			GatewayLeaseTTL:       config.Duration(90 * time.Second),
			AccessGrantRealAccess: true,
		},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Tcenter: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Tcenter, nil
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
	if err := c.validateOverlay(); err != nil {
		return err
	}
	return c.validateSessionBackend()
}

func (c *Config) validateOverlay() error {
	if c.Overlay.Pool == "" {
		return nil
	}
	for _, item := range []struct {
		name  string
		value string
	}{
		{"overlay.pool", c.Overlay.Pool},
		{"overlay.client_pool", c.Overlay.ClientPool},
		{"overlay.network_pool", c.Overlay.NetworkPool},
	} {
		if _, err := netip.ParsePrefix(item.value); err != nil {
			return fmt.Errorf("%s: %w", item.name, err)
		}
	}
	for i, reserved := range c.Overlay.Reserved {
		if _, err := netip.ParsePrefix(reserved); err != nil {
			return fmt.Errorf("overlay.reserved[%d]: %w", i, err)
		}
	}
	if c.Overlay.LeaseTTL.D() <= 0 {
		return errors.New("overlay.lease_ttl: must be positive")
	}
	if c.Overlay.GatewayLeaseTTL.D() <= 0 {
		return errors.New("overlay.gateway_lease_ttl: must be positive")
	}
	if c.Overlay.RenewInterval.D() <= 0 {
		return errors.New("overlay.renew_interval: must be positive")
	}
	if c.Overlay.LeaseTTL.D() < c.Overlay.RenewInterval.D() {
		return errors.New("overlay.lease_ttl: must be >= overlay.renew_interval")
	}
	if c.Overlay.GatewayLeaseTTL.D() < c.Overlay.RenewInterval.D() {
		return errors.New("overlay.gateway_lease_ttl: must be >= overlay.renew_interval")
	}
	return nil
}

// sessionBackend returns the effective shared-state backend (empty = memory).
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

// validateSessionBackend validates the shared session backend: redis requires an
// addr; the TLS boolean toggle needs no extra field. memory is the default
// (private single instance).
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

func Run(ctx context.Context, cfg *Config, log *slog.Logger, connect []string) error {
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

	// First-start bootstrap and startup invariants complete before any external
	// service starts (fail-closed).
	if err := bootstrap(ctx, st, cfg, log); err != nil {
		return err
	}
	if err := validateStartupState(ctx, st, log); err != nil {
		return err
	}
	// T4-D audit outbox dispatcher: chains critical operations serially every 5s
	// (retries on failure, safe across instances).
	go runAuditOutboxDispatcher(ctx, st, log)
	// Gateway invite expiry cleanup: runs once at startup, then every 5 minutes.
	go runGatewayInviteCleanup(ctx, st, log)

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

	log.Info("tcenter host ready", "peer_id", node.Host.ID().String(), "addrs", node.AddrStrings())

	if err := node.DialAndPing(ctx, log, connect); err != nil {
		return err
	}

	var metricsReg *prometheus.Registry
	if cfg.MetricsListen != "" {
		metricsReg = metrics.NewRegistry()
	}

	// Metrics is an interface field: pass it only when a registry actually exists
	// (a typed nil would be judged non-nil and panic)
	opts := server.Options{
		Host:  node.Host,
		Store: st,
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

	limiter, closeLimiter, err := clientLimiter(ctx, cfg)
	if err != nil {
		return fmt.Errorf("client auth limiter: %w", err)
	}
	defer closeLimiter()
	clientSrv, err := clientapi.New(clientapi.Options{
		Host:    node.Host,
		Store:   st,
		Limiter: limiter,
		Log:     log,
	})
	if err != nil {
		return err
	}
	clientSrv.Start()

	overlayPools, err := newOverlayPools(cfg.Overlay)
	if err != nil {
		return fmt.Errorf("overlay pools: %w", err)
	}
	overlayController, err := overlayapi.New(overlayapi.Options{
		Pools:                 overlayPools,
		RenewInterval:         cfg.Overlay.RenewInterval.D(),
		CenterPublicKey:       clientSrv.CenterPublicKey(),
		Signer:                node.PrivateKey(),
		AccessGrantRealAccess: &cfg.Overlay.AccessGrantRealAccess,
	})
	if err != nil {
		return fmt.Errorf("overlay controller: %w", err)
	}
	if revision, state, err := st.LoadOverlayState(ctx); err == nil {
		if err := overlayController.Restore(state); err != nil {
			return fmt.Errorf("restore overlay state: %w", err)
		}
		log.Info("overlay state restored", "revision", revision, "bytes", len(state))
	} else if !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("load overlay state: %w", err)
	}
	stopOverlayStateSaver := startOverlayStateSaver(ctx, st, overlayController, log)
	defer stopOverlayStateSaver()
	var overlayMetrics *overlayMetrics
	if metricsReg != nil {
		overlayMetrics = newOverlayMetrics(metricsReg, overlayController, cfg.Overlay.GatewayLeaseTTL.D())
	}
	overlayServerOpts := overlayapi.ServerOptions{
		Host:                node.Host,
		Controller:          overlayController,
		AuthenticateClient:  overlayClientAuth(clientSrv, st),
		AuthenticateGateway: overlayGatewayAuth(st),
		ClientNames: func(ctx context.Context) (overlayapi.ClientDisplayNames, error) {
			known, err := st.ListKnownPeers(ctx)
			if err != nil {
				return overlayapi.ClientDisplayNames{}, err
			}
			relays, err := st.ListRelays(ctx)
			if err != nil {
				return overlayapi.ClientDisplayNames{}, err
			}
			names := overlayapi.ClientDisplayNames{Gateways: make(map[string]string)}
			for _, k := range known {
				if k.DisplayName != "" {
					names.Gateways[k.PeerID] = k.DisplayName
				}
			}
			for _, r := range relays {
				if r.DisplayName != "" {
					names.Relays = append(names.Relays, overlayapi.DisplayName{
						PeerID: r.PeerID, Name: r.DisplayName,
					})
				}
			}
			return names, nil
		},
		GatewaySeen: func(ctx context.Context, peerID peer.ID) error {
			return st.TouchNodeSeen(ctx, peerID.String(), time.Now())
		},
		Logger: log,
	}
	if metricsReg != nil {
		overlayServerOpts.Metrics = metricsReg
	}
	overlaySrv, err := overlayapi.NewServer(overlayServerOpts)
	if err != nil {
		return fmt.Errorf("overlay api: %w", err)
	}
	overlaySrv.Start()
	defer overlaySrv.Close()
	go runOverlayLeaseSweeper(ctx, log, overlayController, cfg.Overlay.LeaseTTL.D(), overlayMetrics)
	go runOverlayGatewayLeaseSweeper(ctx, log, overlayController, cfg.Overlay.GatewayLeaseTTL.D(), overlayMetrics)

	log.Info("registry protocol serving", "lease_ttl", cfg.LeaseTTL.D().String())
	log.Info("client protocol serving", "protocol", protocol.ClientID)
	log.Info("overlay protocol serving", "protocol", protocol.OverlayID)

	handler, err := httpapi.Handler(httpapi.Options{
		Store: st,
		Log:   log,
		Auth: httpapi.AuthConfig{
			CookieSecure:   cfg.AdminCookieSecure,
			Limiter:        limiter,
			SessionBackend: cfg.sessionBackend(),
			Redis:          cfg.Redis,
		},
		PeerID:              node.Host.ID().String(),
		EnrollEndpoints:     cfg.EnrollEndpoints,
		OverlayStatus:       overlayController,
		OverlayGatewayTTL:   cfg.Overlay.GatewayLeaseTTL.D(),
		OverlayRevoker:      overlayController,
		OverlaySessions:     overlayController,
		OverlayAccessGrants: overlayController,
		OverlayMembership:   overlayController,
		OverlayInspector:    overlayController,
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
	log.Info("tcenter shutting down")
	return nil
}

func newOverlayPools(cfg OverlayConfig) (*overlay.Pools, error) {
	if cfg.Pool == "" {
		cfg = DefaultConfig().Overlay
	}
	overlayPrefix, err := netip.ParsePrefix(cfg.Pool)
	if err != nil {
		return nil, fmt.Errorf("overlay.pool: %w", err)
	}
	clientPool, err := netip.ParsePrefix(cfg.ClientPool)
	if err != nil {
		return nil, fmt.Errorf("overlay.client_pool: %w", err)
	}
	networkPool, err := netip.ParsePrefix(cfg.NetworkPool)
	if err != nil {
		return nil, fmt.Errorf("overlay.network_pool: %w", err)
	}
	reserved := make([]netip.Prefix, 0, len(cfg.Reserved))
	for i, value := range cfg.Reserved {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("overlay.reserved[%d]: %w", i, err)
		}
		reserved = append(reserved, prefix)
	}
	pools, err := overlay.NewPools(overlayPrefix, clientPool, networkPool, reserved)
	if err != nil {
		return nil, err
	}
	return pools, nil
}

func overlayClientAuth(clientSrv *clientapi.Server, st store.Store) overlayapi.ClientAuthFunc {
	return func(ctx context.Context, remote peer.ID, auth *protocol.DeviceAuth, action devicecred.Action) (overlayapi.Identity, error) {
		user, cred, device, err := clientSrv.AuthenticateDevice(ctx, remote, auth, action)
		if err != nil {
			return overlayapi.Identity{}, overlayAuthError(err)
		}
		// Use current membership, intersected with the signed credential, so a
		// user removed from a network cannot keep using a stale overlay route.
		networks, err := st.ListNetworksForUser(ctx, user.ID)
		if err != nil {
			return overlayapi.Identity{}, &overlayapi.Error{
				Code:    protocol.OverlayError_CODE_INTERNAL,
				Message: "store failure",
			}
		}
		ids := make([]uint64, 0, len(networks))
		for _, network := range networks {
			if slices.Contains(cred.GetNetworks(), network.UID) {
				ids = append(ids, network.UID)
			}
		}
		if len(ids) == 0 {
			return overlayapi.Identity{}, &overlayapi.Error{
				Code:    protocol.OverlayError_CODE_NETWORK_FORBIDDEN,
				Message: "device has no overlay network membership",
			}
		}
		return overlayapi.Identity{DeviceID: device.ID, UserID: user.ID, PeerID: remote, Networks: ids}, nil
	}
}

func overlayGatewayAuth(st store.Store) overlayapi.GatewayAuthFunc {
	return func(ctx context.Context, remote peer.ID, req *protocol.OverlayGatewayRegisterRequest) error {
		node, err := st.GetNode(ctx, remote.String())
		if errors.Is(err, store.ErrNotFound) {
			return &overlayapi.Error{
				Code:    protocol.OverlayError_CODE_UNAUTHENTICATED,
				Message: "gateway is not enrolled",
			}
		}
		if err != nil {
			return &overlayapi.Error{
				Code:    protocol.OverlayError_CODE_INTERNAL,
				Message: "store failure",
			}
		}
		if node.NetworkUID != req.GetNetworkUid() {
			return &overlayapi.Error{
				Code:    protocol.OverlayError_CODE_NETWORK_FORBIDDEN,
				Message: "gateway does not belong to the network",
			}
		}
		return nil
	}
}

// startOverlayStateSaver persists the overlay snapshot every second and once
// more on shutdown. The returned stop function waits for the final write so the
// store is not closed underneath it.
func startOverlayStateSaver(ctx context.Context, st store.Store, controller *overlayapi.Controller, log *slog.Logger) func() {
	saveCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		save := func() {
			timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer timeoutCancel()
			state, revision, err := controller.Snapshot()
			if err != nil {
				log.Warn("overlay state snapshot", "err", err)
				return
			}
			if err := st.SaveOverlayState(timeoutCtx, revision, state); err != nil {
				log.Warn("overlay state save", "revision", revision, "err", err)
			}
		}
		save()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-saveCtx.Done():
				save()
				return
			case <-ctx.Done():
				save()
				return
			case <-ticker.C:
				save()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// runOverlayLeaseSweeper expires overlay client bindings that stopped sending
// heartbeats. Gateways remove the VIP/peer binding on their next sync; the
// client receives CODE_LEASE_EXPIRED and can re-join.
func runOverlayLeaseSweeper(ctx context.Context, log *slog.Logger, controller *overlayapi.Controller, ttl time.Duration, metrics *overlayMetrics) {
	if ttl <= 0 {
		return
	}
	interval := leaseSweepInterval(ttl)
	log.Info("overlay lease sweeper running", "ttl", ttl.String(), "interval", interval.String())
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			expired := controller.ExpireClients(now.Add(-ttl))
			if len(expired) > 0 {
				metrics.expired("client", len(expired))
				log.Info("overlay client leases expired",
					"devices", expired, "revision", controller.Revision())
			}
			expiredSessions := controller.ExpireSessions(now)
			if len(expiredSessions) > 0 {
				log.Info("expired overlay sessions", "count", len(expiredSessions))
			}
		}
	}
}

// runOverlayGatewayLeaseSweeper removes sites that stopped registering and
// syncing. Their virtual prefixes are released and access grants remain
// configured but unavailable, mirroring RemoveGateway.
func runOverlayGatewayLeaseSweeper(ctx context.Context, log *slog.Logger, controller *overlayapi.Controller, ttl time.Duration, metrics *overlayMetrics) {
	if ttl <= 0 {
		return
	}
	interval := leaseSweepInterval(ttl)
	log.Info("overlay gateway lease sweeper running", "ttl", ttl.String(), "interval", interval.String())
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			expired := controller.ExpireGateways(now.Add(-ttl))
			if len(expired) > 0 {
				metrics.expired("gateway", len(expired))
				peers := make([]string, len(expired))
				for i, entry := range expired {
					peers[i] = entry.PeerID.String()
				}
				log.Info("overlay gateway leases expired",
					"peers", peers, "revision", controller.Revision())
			}
		}
	}
}

// leaseSweepInterval keeps expiry checks at most 10s apart while still running
// three times per TTL for short test configurations.
func leaseSweepInterval(ttl time.Duration) time.Duration {
	interval := ttl / 3
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 10*time.Second {
		interval = 10 * time.Second
	}
	return interval
}

func overlayAuthError(err error) error {
	var authErr *clientapi.AuthError
	if errors.As(err, &authErr) {
		code := protocol.OverlayError_CODE_UNAUTHENTICATED
		switch authErr.Code {
		case protocol.ClientError_CODE_CREDENTIAL_EXPIRED:
			code = protocol.OverlayError_CODE_CREDENTIAL_EXPIRED
		case protocol.ClientError_CODE_DEVICE_REVOKED:
			code = protocol.OverlayError_CODE_DEVICE_REVOKED
		case protocol.ClientError_CODE_INTERNAL:
			code = protocol.OverlayError_CODE_INTERNAL
		}
		return &overlayapi.Error{Code: code, Message: authErr.Message}
	}
	return err
}

// —— Audit outbox dispatch ——

const auditOutboxInterval = 5 * time.Second

// gatewayInviteCleanupInterval is the gateway invite expiry cleanup period. It
// runs once at startup; failures only log and do not affect enrollment, listing,
// or other maintenance loops.
const gatewayInviteCleanupInterval = 5 * time.Minute

func runGatewayInviteCleanup(ctx context.Context, st store.Store, log *slog.Logger) {
	cleanup := func() {
		n, err := st.ExpireGatewayInvites(ctx, time.Now())
		if err != nil {
			log.Warn("gateway invite cleanup failed", "err", err)
			return
		}
		if n > 0 {
			log.Info("gateway invites expired", "count", n)
		}
	}
	cleanup()
	t := time.NewTicker(gatewayInviteCleanupInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cleanup()
		}
	}
}

// runAuditOutboxDispatcher processes one batch of pending outbox rows every 5s
// and runs one catch-up pass at startup. Processing is one atomic transaction per
// row (chaining + marking processed); across instances it is serialized by SKIP
// LOCKED/the chain-head lock. Cancelling ctx exits gracefully.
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

// clientLimiter provides the same login rate-limit/lockout instance to the console and the client libp2p protocol.
func clientLimiter(ctx context.Context, cfg *Config) (sharedstate.Limiter, func(), error) {
	if cfg.sessionBackend() != httpapi.SessionBackendRedis {
		return sharedstate.NewMemoryLimiter(), func() {}, nil
	}
	rs, err := sharedstate.NewRedisSessionStoreFromConfig(ctx, cfg.Redis)
	if err != nil {
		return nil, nil, err
	}
	return sharedstate.NewRedisLimiter(rs.Client()), func() { _ = rs.Close(context.Background()) }, nil
}
