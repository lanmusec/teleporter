package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/njarr/overlink/internal/config"
)

type TUNConfig struct {
	Name string `yaml:"name"`
	MTU  int    `yaml:"mtu"`
}

type Config struct {
	IdentityKey      string     `yaml:"identity_key"`
	OlregEndpoints   []string   `yaml:"olreg_endpoints"`
	ReachableSubnets []string   `yaml:"reachable_subnets"`
	TUN              TUNConfig  `yaml:"tun"`
	ACLFile          string     `yaml:"acl_file"`
	Log              config.Log `yaml:"log"`
}

type file struct {
	Olgw Config `yaml:"olgw"`
}

func DefaultConfig() *Config {
	return &Config{
		TUN: TUNConfig{Name: "tun0", MTU: 1350},
		Log: config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	var f file
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Olgw, nil
}

func (c *Config) Validate() error {
	if c.IdentityKey == "" {
		return errors.New("identity_key: required")
	}
	if len(c.OlregEndpoints) == 0 {
		return errors.New("olreg_endpoints: at least one endpoint is required")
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

func Run(ctx context.Context, cfg *Config, log *slog.Logger) error {
	log.Info("olgw starting",
		"olreg_endpoints", len(cfg.OlregEndpoints),
		"reachable_subnets", cfg.ReachableSubnets,
		"tun", cfg.TUN.Name,
		"mtu", cfg.TUN.MTU,
	)
	<-ctx.Done()
	log.Info("olgw shutting down")
	return nil
}
