package relay

import (
	"context"
	"errors"
	"log/slog"
	"time"

	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"

	"github.com/njarr/overlink/internal/config"
	"github.com/njarr/overlink/internal/p2p"
	"github.com/njarr/overlink/internal/regclient"
)

type LimitsConfig struct {
	// MaxReservations 是全网预留槽位上限；MaxCircuits 是每个对等体的并发电路数上限。
	MaxReservations int             `yaml:"max_reservations"`
	MaxCircuits     int             `yaml:"max_circuits"`
	ReservationTTL  config.Duration `yaml:"reservation_ttl"`
	// CircuitDuration / CircuitDataBytes 是单条电路的重置限额（时长、每方向字节数）。
	CircuitDuration  config.Duration `yaml:"circuit_duration"`
	CircuitDataBytes int64           `yaml:"circuit_data_bytes"`
	BufferSize       int             `yaml:"buffer_size"`
}

type Config struct {
	Listen            []string     `yaml:"listen"`
	IdentityKey       string       `yaml:"identity_key"`
	PrivateNetworkKey string       `yaml:"private_network_key"`
	OlregEndpoints    []string     `yaml:"olreg_endpoints"`
	Region            string       `yaml:"region"`
	RegisterInterval  config.Duration `yaml:"register_interval"`
	Limits            LimitsConfig `yaml:"limits"`
	Log               config.Log   `yaml:"log"`
}

type file struct {
	Olrel Config `yaml:"olrel"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen:           []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		RegisterInterval: config.Duration(30 * time.Second),
		Limits: LimitsConfig{
			MaxReservations:  4096,
			MaxCircuits:      16,
			ReservationTTL:   config.Duration(time.Hour),
			CircuitDuration:  config.Duration(2 * time.Minute),
			CircuitDataBytes: 128 << 20,
			BufferSize:       2048,
		},
		Log: config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Olrel: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Olrel, nil
}

func (c *Config) Validate() error {
	if len(c.Listen) == 0 {
		return errors.New("listen: at least one multiaddr is required")
	}
	if c.IdentityKey == "" {
		return errors.New("identity_key: required")
	}
	if len(c.OlregEndpoints) == 0 {
		return errors.New("olreg_endpoints: at least one endpoint is required")
	}
	if c.RegisterInterval.D() <= 0 {
		return errors.New("register_interval: must be positive")
	}
	if c.Limits.MaxReservations <= 0 {
		return errors.New("limits.max_reservations: must be positive")
	}
	if c.Limits.MaxCircuits <= 0 {
		return errors.New("limits.max_circuits: must be positive")
	}
	if c.Limits.ReservationTTL.D() <= 0 {
		return errors.New("limits.reservation_ttl: must be positive")
	}
	if c.Limits.CircuitDuration.D() <= 0 {
		return errors.New("limits.circuit_duration: must be positive")
	}
	if c.Limits.CircuitDataBytes <= 0 {
		return errors.New("limits.circuit_data_bytes: must be positive")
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

	// 直接构造 relay 服务（不经 libp2p.EnableRelayService 的"公网可达"门控：
	// 是否对外服务由部署决定，NAT 后的测试/内网环境也需要能跑）。
	// 从 DefaultResources 出发覆盖：WithResources 是整体替换，未显式设置
	// 的约束字段会变成 0 值（如 MaxReservationsPerIP=0 将拒绝一切预留）。
	res := relayv2.DefaultResources()
	res.MaxReservations = cfg.Limits.MaxReservations
	res.MaxCircuits = cfg.Limits.MaxCircuits
	res.ReservationTTL = cfg.Limits.ReservationTTL.D()
	res.BufferSize = cfg.Limits.BufferSize
	res.Limit = &relayv2.RelayLimit{
		Duration: cfg.Limits.CircuitDuration.D(),
		Data:     cfg.Limits.CircuitDataBytes,
	}
	relaySvc, err := relayv2.New(node.Host, relayv2.WithResources(res))
	if err != nil {
		return err
	}
	defer relaySvc.Close()

	log.Info("olrel host ready",
		"peer_id", node.Host.ID().String(),
		"addrs", node.AddrStrings(),
		"region", cfg.Region,
		"max_reservations", cfg.Limits.MaxReservations,
	)

	if err := node.DialAndPing(ctx, log, connect); err != nil {
		return err
	}

	client, err := regclient.New(node.Host, cfg.OlregEndpoints, cfg.RegisterInterval.D(), log)
	if err != nil {
		return err
	}
	go registerLoop(ctx, client, cfg, log)

	<-ctx.Done()
	log.Info("olrel shutting down")
	return nil
}

// registerLoop 周期向注册中心登记（登记即续期；失败退避重试）。
func registerLoop(ctx context.Context, client *regclient.Client, cfg *Config, log *slog.Logger) {
	params := regclient.RelayParams{
		Region:          cfg.Region,
		MaxReservations: uint32(cfg.Limits.MaxReservations),
	}
	backoff := time.Second
	for ctx.Err() == nil {
		if err := client.RegisterRelay(ctx, params); err != nil {
			log.Warn("relay register failed", "err", err, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		log.Info("relay registered with olreg", "region", cfg.Region)
		backoff = time.Second

		select {
		case <-ctx.Done():
			return
		case <-time.After(cfg.RegisterInterval.D()):
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
