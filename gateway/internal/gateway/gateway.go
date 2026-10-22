package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/config"
	"github.com/lanmusec/teleporter/shared/metrics"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
	"github.com/lanmusec/teleporter/shared/version"
)

// TUNConfig 仅保留设备名（资源类）；MTU 由中心 NodeConfig 下发。
type TUNConfig struct {
	Name string `yaml:"name"`
}

type Config struct {
	// EnrollToken 是首次入网令牌（tp-enr-...，控制台签发）；首次注册后可从本地移除
	// （重启凭状态缓存 + 中心 known_peers 免 token）。
	EnrollToken       string   `yaml:"enroll_token"`
	Listen            []string `yaml:"listen"`
	IdentityKey       string   `yaml:"identity_key"`
	PrivateNetworkKey string   `yaml:"private_network_key"`
	TcenterEndpoints  []string `yaml:"tcenter_endpoints"`
	// ReachableSubnets 是首次注册的网段声明值；此后中心权威（NodeConfig 下发）。
	ReachableSubnets []string `yaml:"reachable_subnets"`
	// StateCache 持久化控制面快照（配置+路由+ACL），兼作降级与"曾入网"凭据。
	StateCache    string     `yaml:"state_cache"`
	MetricsListen string     `yaml:"metrics_listen"`
	TUN           TUNConfig  `yaml:"tun"`
	Log           config.Log `yaml:"log"`
}

type file struct {
	Tgateway Config `yaml:"tgateway"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen: []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		TUN:    TUNConfig{Name: "tun0"},
		Log:    config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Tgateway: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Tgateway, nil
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
	// 无 token 且无本地入网凭据（状态缓存）→ 拒绝启动，不静默绕过准入。
	if c.EnrollToken == "" && loadStateCache(c.StateCache) == nil {
		return errors.New("enroll_token: required for first enrollment (no cached state found); issue a token via the tcenter admin API")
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

	log.Info("tgateway host ready",
		"peer_id", node.Host.ID().String(),
		"addrs", node.AddrStrings(),
		"reachable_subnets", cfg.ReachableSubnets,
	)

	// 先启动注册与中继预留（产生首个经中继观测的公网地址，DCUtR 服务由此激活），
	// 再做调试连接——避免对端在打洞处理器就绪前触发。
	// 续约间隔先以 bootstrap 值启动，NodeConfig 到达后热更为中心值。
	client, err := regclient.New(node.Host, cfg.TcenterEndpoints, bootstrapRenewEvery, log)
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
	// 重启凭缓存 + 中心 known_peers 免 token，并作为 tcenter 不可达时的降级依据）。
	go saveFirstStateCache(ctx, client, cfg.StateCache, log)
	go runRelayManager(ctx, node, client, log, relayMetrics)
	go watchConfig(ctx, client, log)

	// 数据面参数（开关/MTU/MSS）全部来自中心 NodeConfig：等待首个配置
	// （中心暂不可达时回退状态缓存），关闭或取不到配置则不启动数据面。
	dpDone := make(chan struct{})
	go func() {
		defer close(dpDone)
		conf := waitConfig(ctx, client, cfg.StateCache, log)
		if conf == nil {
			log.Warn("no node config available, datapath not started")
			return
		}
		if !conf.DatapathEnabled {
			log.Info("datapath disabled by center config", "config_revision", conf.ConfigRevision)
			return
		}
		if err := runDatapath(ctx, node, client, cfg, conf, log, metricsReg); err != nil {
			log.Error("datapath exited", "err", err)
		}
	}()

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
	log.Info("tgateway shutting down")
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

// bootstrapRenewEvery 是 NodeConfig 到达前的续约间隔引导值（随后热更为中心值）。
const bootstrapRenewEvery = 20 * time.Second

// waitConfig 等待首个完整 NodeConfig：先等实时配置（3s），超时回退状态缓存
// （降级自洽），两者都无则继续等待实时配置到达。
func waitConfig(ctx context.Context, client *regclient.Client, stateCachePath string, log *slog.Logger) *protocol.NodeConfig {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := client.State(); st != nil && st.Config != nil {
			return st.Config
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(200 * time.Millisecond):
		}
	}
	if st := loadStateCache(stateCachePath); st != nil && st.Config != nil {
		log.Info("using cached node config (center unreachable)", "config_revision", st.Config.ConfigRevision)
		return st.Config
	}
	for {
		if st := client.State(); st != nil && st.Config != nil {
			return st.Config
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// watchConfig 应用中心配置的网关侧热更：续约间隔即时生效；tun_mtu / 数据面
// 开关变更仅日志提示"待重启生效"（MSS 热更由数据面循环跟随 revision 处理）。
func watchConfig(ctx context.Context, client *regclient.Client, log *slog.Logger) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var last *protocol.NodeConfig
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st := client.State()
		if st == nil || st.Config == nil {
			continue
		}
		conf := st.Config
		if last == nil {
			client.SetRenewEvery(time.Duration(conf.RenewIntervalSec) * time.Second)
			log.Info("node config adopted",
				"network", conf.Network,
				"config_revision", conf.ConfigRevision,
				"renew_interval_sec", conf.RenewIntervalSec,
				"tun_mtu", conf.TunMtu,
				"mss_clamp", conf.MssClamp,
				"datapath_enabled", conf.DatapathEnabled,
			)
			last = conf
			continue
		}
		if conf.ConfigRevision == last.ConfigRevision {
			continue
		}
		if conf.RenewIntervalSec != last.RenewIntervalSec {
			client.SetRenewEvery(time.Duration(conf.RenewIntervalSec) * time.Second)
			log.Info("config applied: renew interval",
				"renew_interval_sec", conf.RenewIntervalSec,
				"config_revision", conf.ConfigRevision)
		}
		if conf.TunMtu != last.TunMtu {
			client.SetRestartPending(true)
			log.Warn("config change requires restart: tun_mtu", "old", last.TunMtu, "new", conf.TunMtu)
		}
		if conf.DatapathEnabled != last.DatapathEnabled {
			client.SetRestartPending(true)
			log.Warn("config change requires restart: datapath_enabled", "old", last.DatapathEnabled, "new", conf.DatapathEnabled)
		}
		last = conf
	}
}
