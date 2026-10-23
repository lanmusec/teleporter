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

// ProxyConfig 是网关本地代理资源参数；中心 NodeConfig 到达后以中心值为准，
// 本地值仅作引导与缺省。
type ProxyConfig struct {
	MaxStreams     uint32 `yaml:"max_streams"`
	IdleTimeoutSec uint32 `yaml:"idle_timeout_sec"`
	UDPEnabled     bool   `yaml:"udp_enabled"`
}

type Config struct {
	// EnrollToken 是首次入网令牌（tp-enr-...，控制台签发）；首次注册后可从本地移除
	// （重启凭状态缓存 + 中心 known_peers 免 token）。
	EnrollToken       string   `yaml:"enroll_token"`
	Listen            []string `yaml:"listen"`
	IdentityKey       string   `yaml:"identity_key"`
	PrivateNetworkKey string   `yaml:"private_network_key"`
	TcenterEndpoints  []string `yaml:"tcenter_endpoints"`
	// EgressCIDRs 是网关可出口的 CIDR；首次注册声明值，此后中心权威（NodeConfig 下发）。
	EgressCIDRs []string `yaml:"egress_cidrs"`
	// StateCache 持久化控制面快照（配置 + ProxyACL + 设备撤销），兼作降级与"曾入网"凭据。
	StateCache    string      `yaml:"state_cache"`
	MetricsListen string      `yaml:"metrics_listen"`
	Proxy         ProxyConfig `yaml:"proxy"`
	Log           config.Log  `yaml:"log"`
}

type file struct {
	Tgateway Config `yaml:"tgateway"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen: []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		Proxy: ProxyConfig{
			MaxStreams:     256,
			IdleTimeoutSec: 300,
			UDPEnabled:     true,
		},
		Log: config.Log{Level: "info"},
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
	if len(c.EgressCIDRs) == 0 {
		return errors.New("egress_cidrs: at least one CIDR is required")
	}
	for _, s := range c.EgressCIDRs {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("egress_cidrs: invalid CIDR %q", s)
		}
	}
	if c.Proxy.MaxStreams == 0 || c.Proxy.MaxStreams > 65535 {
		return errors.New("proxy.max_streams: must be in [1, 65535]")
	}
	if c.Proxy.IdleTimeoutSec == 0 || c.Proxy.IdleTimeoutSec > 86400 {
		return errors.New("proxy.idle_timeout_sec: must be in [1, 86400]")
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
	var proxyMetrics *proxyMetrics
	if metricsReg != nil {
		proxyMetrics = newProxyMetrics(metricsReg)
	} else {
		proxyMetrics = newProxyMetrics(nil)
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
		"egress_cidrs", cfg.EgressCIDRs,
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
	proxySrv := newProxyServer(node.Host, client, cfg, log, proxyMetrics)
	proxySrv.audit = newProxyAuditReporter(ctx, client, log, proxyMetrics)
	proxySrv.Start()
	params := regclient.Params{
		EnrollToken: cfg.EnrollToken,
		EgressCIDRs: cfg.EgressCIDRs,
		Version:     version.Version,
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

// watchConfig 应用中心配置的网关侧热更：续约间隔即时生效；代理资源参数由
// proxyServer 在每次连接时读取最新 State，无需重启。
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
		if last == nil || conf.ConfigRevision != last.ConfigRevision {
			client.SetRenewEvery(time.Duration(conf.RenewIntervalSec) * time.Second)
			log.Info("node config adopted",
				"network", conf.Network,
				"config_revision", conf.ConfigRevision,
				"renew_interval_sec", conf.RenewIntervalSec,
				"egress_cidrs", conf.EgressCidrs,
				"proxy_max_streams", conf.GetProxy().GetMaxStreams(),
				"proxy_idle_timeout_sec", conf.GetProxy().GetIdleTimeoutSec(),
				"proxy_udp_enabled", conf.GetProxy().GetUdpEnabled(),
			)
			last = conf
		}
	}
}
