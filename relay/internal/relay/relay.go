package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/config"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
)

// LimitsConfig 是本地资源类参数；region 与配额（MaxReservations、电路限额）
// 由中心配置下发（NodeConfig），不再本地配置、不再自报。
type LimitsConfig struct {
	MaxCircuits    int             `yaml:"max_circuits"`
	ReservationTTL config.Duration `yaml:"reservation_ttl"`
	BufferSize     int             `yaml:"buffer_size"`
}

type Config struct {
	Listen            []string        `yaml:"listen"`
	IdentityKey       string          `yaml:"identity_key"`
	PrivateNetworkKey string          `yaml:"private_network_key"`
	TcenterEndpoints  []string        `yaml:"tcenter_endpoints"`
	RegisterInterval  config.Duration `yaml:"register_interval"`
	// AnnounceAddrs 是显式对外通告地址（NAT/云 EIP 场景填写公网地址）。
	// 设置后原样上报；留空则上报监听地址中的非 loopback 地址。
	AnnounceAddrs []string     `yaml:"announce_addrs"`
	Limits        LimitsConfig `yaml:"limits"`
	Log           config.Log   `yaml:"log"`
}

type file struct {
	Trelay Config `yaml:"trelay"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen:           []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		RegisterInterval: config.Duration(30 * time.Second),
		Limits: LimitsConfig{
			MaxCircuits:    16,
			ReservationTTL: config.Duration(time.Hour),
			BufferSize:     2048,
		},
		Log: config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Trelay: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Trelay, nil
}

func (c *Config) Validate() error {
	if len(c.Listen) == 0 {
		return errors.New("listen: at least one multiaddr is required")
	}
	if c.IdentityKey == "" {
		return errors.New("identity_key: required")
	}
	if len(c.TcenterEndpoints) == 0 {
		return errors.New("tcenter_endpoints: at least one endpoint is required")
	}
	for _, s := range c.AnnounceAddrs {
		addr, err := ma.NewMultiaddr(s)
		if err != nil {
			return fmt.Errorf("announce_addrs: invalid multiaddr %q: %w", s, err)
		}
		if !p2p.IsAdvertisableAddr(addr) {
			return fmt.Errorf("announce_addrs: %q is loopback or unspecified; configure the public address", s)
		}
	}
	if c.RegisterInterval.D() <= 0 {
		return errors.New("register_interval: must be positive")
	}
	if c.Limits.MaxCircuits <= 0 {
		return errors.New("limits.max_circuits: must be positive")
	}
	if c.Limits.ReservationTTL.D() <= 0 {
		return errors.New("limits.reservation_ttl: must be positive")
	}
	if c.Limits.BufferSize <= 0 {
		return errors.New("limits.buffer_size: must be positive")
	}
	return nil
}

// advertisedAddrs 返回对外通告地址：显式 announce_addrs 优先；否则从监听地址
// 中剔除 loopback/unspecified。无可用地址时报错，避免向中心上报不可达地址。
func advertisedAddrs(cfg *Config, hostAddrs []ma.Multiaddr) ([]string, error) {
	if len(cfg.AnnounceAddrs) > 0 {
		return append([]string(nil), cfg.AnnounceAddrs...), nil
	}
	seen := make(map[string]struct{}, len(hostAddrs))
	out := make([]string, 0, len(hostAddrs))
	for _, addr := range hostAddrs {
		if !p2p.IsAdvertisableAddr(addr) {
			continue
		}
		s := addr.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("no non-loopback address to advertise; set announce_addrs to the public address")
	}
	return out, nil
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

	adv, err := advertisedAddrs(cfg, node.Host.Addrs())
	if err != nil {
		return err
	}
	log.Info("trelay host ready",
		"peer_id", node.Host.ID().String(),
		"addrs", node.AddrStrings(),
		"announce_addrs", adv,
	)

	if err := node.DialAndPing(ctx, log, connect); err != nil {
		return err
	}

	// 中继配置中心权威且不可自举：先向 tcenter 登记（仅上报地址）拿到配置，
	// 再按配置构造 relay 服务。中心不可达则启动失败（不静默走本地值）。
	client, err := regclient.New(node.Host, cfg.TcenterEndpoints, cfg.RegisterInterval.D(), log)
	if err != nil {
		return err
	}
	rc, err := firstRegister(ctx, client, cfg, node, log)
	if err != nil {
		return err
	}
	log.Info("relay config adopted from tcenter",
		"region", rc.Region,
		"max_reservations", rc.MaxReservations,
		"circuit_duration_sec", rc.CircuitDurationSec,
		"circuit_data_bytes", rc.CircuitDataBytes,
		"circuit_unlimited", rc.CircuitDurationSec == 0 && rc.CircuitDataBytes == 0,
	)

	relaySvc, err := newRelayService(node.Host, rc, cfg.Limits)
	if err != nil {
		return err
	}
	defer relaySvc.Close()

	log.Info("trelay relay service ready", "region", rc.Region, "max_reservations", rc.MaxReservations)

	go registerLoop(ctx, client, cfg, node, rc, log)

	<-ctx.Done()
	log.Info("trelay shutting down")
	return nil
}

// firstRegister 阻塞直至首次登记成功或 ctx 结束。
func firstRegister(ctx context.Context, client *regclient.Client, cfg *Config, node *p2p.Node, log *slog.Logger) (*protocol.NodeConfig, error) {
	backoff := time.Second
	for ctx.Err() == nil {
		addrs, err := advertisedAddrs(cfg, node.Host.Addrs())
		if err != nil {
			return nil, err
		}
		rc, err := client.RegisterRelay(ctx, addrs)
		if err == nil {
			return rc, nil
		}
		log.Warn("relay register failed", "err", err, "retry_in", backoff.String())
		if !sleepCtx(ctx, backoff) {
			break
		}
		backoff = min(backoff*2, 30*time.Second)
	}
	return nil, ctx.Err()
}

// newRelayService 按中心配置（配额/电路限额）+ 本地资源参数构造 relay 服务。
// 直接构造（不经 libp2p.EnableRelayService 的"公网可达"门控：是否对外服务由
// 部署决定，NAT 后的测试/内网环境也需要能跑）。WithResources 是整体替换，须
// 从 DefaultResources 出发覆盖（未设置字段取 0 会拒绝一切预留）。
func newRelayService(h host.Host, rc *protocol.NodeConfig, lim LimitsConfig) (*relayv2.Relay, error) {
	if rc.MaxReservations == 0 {
		return nil, errors.New("center relay config invalid: max_reservations is 0")
	}
	limit, err := circuitLimit(rc.CircuitDurationSec, rc.CircuitDataBytes)
	if err != nil {
		return nil, fmt.Errorf("center relay config invalid: %w", err)
	}
	res := relayv2.DefaultResources()
	res.MaxReservations = int(rc.MaxReservations)
	res.MaxCircuits = lim.MaxCircuits
	res.ReservationTTL = lim.ReservationTTL.D()
	res.BufferSize = lim.BufferSize
	res.Limit = limit
	return relayv2.New(h, relayv2.WithResources(res))
}

// circuitLimit 把中心配置转换为 libp2p 的单电路限额；0/0 表示不限制。
// 注意 libp2p 用 Limit == nil 表示不限制：若传入非 nil 的 RelayLimit，
// 即使字段为 0 也会立即设置 deadline 并把可转发数据量限制为 0，因此
// 不能在此处用 0 值结构体表达"不限制"。时长与流量也无法单独关闭，
// 所以非 0/0 时必须两项同时为正。
func circuitLimit(durationSec uint32, dataBytes uint64) (*relayv2.RelayLimit, error) {
	if durationSec == 0 && dataBytes == 0 {
		return nil, nil
	}
	if durationSec == 0 || dataBytes == 0 {
		return nil, errors.New("circuit_duration_sec and circuit_data_bytes must both be 0 (unlimited) or both positive")
	}
	if dataBytes > math.MaxInt64 {
		return nil, errors.New("circuit_data_bytes is too large")
	}
	return &relayv2.RelayLimit{
		Duration: time.Duration(durationSec) * time.Second,
		Data:     int64(dataBytes),
	}, nil
}

// registerLoop 周期向注册中心登记（登记即续期；失败退避重试），
// 并响应中心配置变更：region 由中心存储即时生效（登记值），
// 配额（预留/电路限额）作用于 relay 服务构造参数 → 变更提示重启。
func registerLoop(ctx context.Context, client *regclient.Client, cfg *Config, node *p2p.Node, first *protocol.NodeConfig, log *slog.Logger) {
	current := first
	backoff := time.Second
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(cfg.RegisterInterval.D()):
		}

		addrs, aerr := advertisedAddrs(cfg, node.Host.Addrs())
		if aerr != nil {
			log.Warn("relay advertise addrs unavailable", "err", aerr, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		rc, err := client.RegisterRelay(ctx, addrs)
		if err != nil {
			log.Warn("relay register failed", "err", err, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second

		if rc.Region != current.Region {
			log.Info("relay region updated by center", "old", current.Region, "new", rc.Region)
		}
		if rc.MaxReservations != current.MaxReservations ||
			rc.CircuitDurationSec != current.CircuitDurationSec ||
			rc.CircuitDataBytes != current.CircuitDataBytes {
			log.Warn("relay quota changed by center: restart required to apply",
				"old_max_reservations", current.MaxReservations, "new_max_reservations", rc.MaxReservations,
				"old_circuit_duration_sec", current.CircuitDurationSec, "new_circuit_duration_sec", rc.CircuitDurationSec,
				"old_circuit_data_bytes", current.CircuitDataBytes, "new_circuit_data_bytes", rc.CircuitDataBytes)
		}
		current = rc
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
