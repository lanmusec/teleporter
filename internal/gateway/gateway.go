package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/njarr/overlink/internal/config"
	"github.com/njarr/overlink/internal/metrics"
	"github.com/njarr/overlink/internal/p2p"
	"github.com/njarr/overlink/internal/regclient"
	"github.com/njarr/overlink/internal/version"
)

type TUNConfig struct {
	Name string `yaml:"name"`
	MTU  int    `yaml:"mtu"`
}

type DatapathConfig struct {
	// Enabled 打开 TUN 数据面（需 CAP_NET_ADMIN）；关闭时网关仅提供控制面。
	Enabled bool `yaml:"enabled"`
	// MSSClamp 在 TCP SYN 上夹紧 MSS，避免经 1350 MTU 隧道时产生分片。
	MSSClamp bool `yaml:"mss_clamp"`
}

type Config struct {
	// EnrollToken 是首次入网令牌（ol-enr-...，控制台签发）；首次注册后可从本地移除
	// （重启凭状态缓存 + 中心 known_peers 免 token）。
	EnrollToken       string          `yaml:"enroll_token"`
	Listen            []string        `yaml:"listen"`
	IdentityKey       string          `yaml:"identity_key"`
	PrivateNetworkKey string          `yaml:"private_network_key"`
	OlregEndpoints    []string        `yaml:"olreg_endpoints"`
	ReachableSubnets  []string        `yaml:"reachable_subnets"`
	RenewInterval     config.Duration `yaml:"renew_interval"`
	TUN               TUNConfig       `yaml:"tun"`
	Datapath          DatapathConfig  `yaml:"datapath"`
	ACLFile           string          `yaml:"acl_file"`
	MetricsListen     string          `yaml:"metrics_listen"`
	Log               config.Log      `yaml:"log"`
}

type file struct {
	Olgw Config `yaml:"olgw"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen:        []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		RenewInterval: config.Duration(20 * time.Second),
		TUN:           TUNConfig{Name: "tun0", MTU: 1350},
		Datapath:      DatapathConfig{Enabled: true, MSSClamp: true},
		Log:           config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Olgw: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Olgw, nil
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
	// 无 token 且无本地入网凭据（状态缓存）→ 拒绝启动，不静默绕过准入。
	if c.EnrollToken == "" && loadStateCache(c.ACLFile) == nil {
		return errors.New("enroll_token: required for first enrollment (no cached state found); issue a token via the olreg admin API")
	}
	if c.RenewInterval.D() <= 0 {
		return errors.New("renew_interval: must be positive")
	}
	if len(c.ReachableSubnets) == 0 {
		return errors.New("reachable_subnets: at least one subnet is required")
	}
	for _, s := range c.ReachableSubnets {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("reachable_subnets: invalid CIDR %q", s)
		}
	}
	if c.TUN.Name == "" {
		return errors.New("tun.name: required")
	}
	if c.TUN.MTU <= 0 {
		return errors.New("tun.mtu: must be positive")
	}
	return nil
}

func Run(ctx context.Context, cfg *Config, log *slog.Logger, connect []string, connectDelay, pingInterval time.Duration) error {
	hpMetrics := newHolePunchMetrics()
	relayMetrics := newRelayMetrics()
	var metricsReg *prometheus.Registry
	if cfg.MetricsListen != "" {
		metricsReg = metrics.NewRegistry()
	}

	node, err := p2p.New(p2p.Options{
		IdentityKeyPath:    cfg.IdentityKey,
		ListenAddrs:        cfg.Listen,
		PrivateNetworkKey:  cfg.PrivateNetworkKey,
		Logger:             log,
		EnableHolePunching: true,
		HolePunchHook:      hpMetrics.observe,
	})
	if err != nil {
		return err
	}
	defer node.Close()

	log.Info("olgw host ready",
		"peer_id", node.Host.ID().String(),
		"addrs", node.AddrStrings(),
		"reachable_subnets", cfg.ReachableSubnets,
	)

	// 先启动注册与中继预留（产生首个经中继观测的公网地址，DCUtR 服务由此激活），
	// 再做调试连接——避免对端在打洞处理器就绪前触发。
	client, err := regclient.New(node.Host, cfg.OlregEndpoints, cfg.RenewInterval.D(), log)
	if err != nil {
		return err
	}
	if metricsReg != nil {
		metricsReg.MustRegister(newControlCollector(client, hpMetrics, relayMetrics))
		go metrics.Serve(ctx, cfg.MetricsListen, metricsReg, log)
	}
	params := regclient.Params{
		EnrollToken:      cfg.EnrollToken,
		ReachableSubnets: cfg.ReachableSubnets,
		Version:          version.Version,
	}
	go func() {
		if err := client.Run(ctx, params); err != nil {
			log.Error("registration loop exited", "err", err)
		}
	}()
	// 入网凭据：注册成功即落一次状态缓存（之后 token 可从配置移除；
	// 重启凭缓存 + 中心 known_peers 免 token，并作为 olreg 不可达时的降级依据）。
	go saveFirstStateCache(ctx, client, cfg.ACLFile, log)
	go runRelayManager(ctx, node, client, log, relayMetrics)

	dpDone := make(chan struct{})
	if cfg.Datapath.Enabled {
		go func() {
			defer close(dpDone)
			if err := runDatapath(ctx, node, client, cfg, log, metricsReg); err != nil {
				log.Error("datapath exited", "err", err)
			}
		}()
	} else {
		close(dpDone)
	}

	if len(connect) > 0 {
		if connectDelay > 0 {
			log.Info("delaying debug connect", "delay", connectDelay.String())
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(connectDelay):
			}
		}
		if err := node.DialAndPing(ctx, log, connect); err != nil {
			return err
		}
		if pingInterval > 0 {
			go func() {
				t := time.NewTicker(pingInterval)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						if err := node.DialAndPing(ctx, log, connect); err != nil {
							log.Warn("periodic ping failed", "err", err)
						}
					}
				}
			}()
		}
	}

	<-ctx.Done()
	select {
	case <-dpDone: // 等待数据面收尾（清理路由、打印统计）
	case <-time.After(3 * time.Second):
	}
	log.Info("olgw shutting down")
	return nil
}

// saveFirstStateCache 等待首次注册成功并持久化一次状态快照（入网凭据）。
func saveFirstStateCache(ctx context.Context, client *regclient.Client, path string, log *slog.Logger) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st := client.State()
			if st == nil {
				continue
			}
			if err := saveStateCache(path, st); err != nil {
				log.Warn("save state cache failed", "err", err)
			}
			return
		}
	}
}
