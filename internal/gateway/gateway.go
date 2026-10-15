package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/njarr/overlink/internal/config"
	"github.com/njarr/overlink/internal/p2p"
	"github.com/njarr/overlink/internal/regclient"
	"github.com/njarr/overlink/internal/version"
)

type TUNConfig struct {
	Name string `yaml:"name"`
	MTU  int    `yaml:"mtu"`
}

type Config struct {
	Listen            []string        `yaml:"listen"`
	IdentityKey       string          `yaml:"identity_key"`
	PrivateNetworkKey string          `yaml:"private_network_key"`
	OlregEndpoints    []string        `yaml:"olreg_endpoints"`
	ReachableSubnets  []string        `yaml:"reachable_subnets"`
	RenewInterval     config.Duration `yaml:"renew_interval"`
	TUN               TUNConfig       `yaml:"tun"`
	ACLFile           string          `yaml:"acl_file"`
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

	log.Info("olgw host ready",
		"peer_id", node.Host.ID().String(),
		"addrs", node.AddrStrings(),
		"reachable_subnets", cfg.ReachableSubnets,
	)

	if err := node.DialAndPing(ctx, log, connect); err != nil {
		return err
	}

	client, err := regclient.New(node.Host, cfg.OlregEndpoints, cfg.RenewInterval.D(), log)
	if err != nil {
		return err
	}
	params := regclient.Params{
		ReachableSubnets: cfg.ReachableSubnets,
		Version:          version.Version,
	}
	go func() {
		if err := client.Run(ctx, params); err != nil {
			log.Error("registration loop exited", "err", err)
		}
	}()
	go runRelayManager(ctx, node, client, log)

	<-ctx.Done()
	log.Info("olgw shutting down")
	return nil
}
