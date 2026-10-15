package relay

import (
	"context"
	"errors"
	"log/slog"

	"github.com/njarr/overlink/internal/config"
	"github.com/njarr/overlink/internal/p2p"
)

type Config struct {
	Listen            []string   `yaml:"listen"`
	IdentityKey       string     `yaml:"identity_key"`
	PrivateNetworkKey string     `yaml:"private_network_key"`
	OlregEndpoints    []string   `yaml:"olreg_endpoints"`
	Log               config.Log `yaml:"log"`
}

type file struct {
	Olrel Config `yaml:"olrel"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen: []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		Log:    config.Log{Level: "info"},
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

	log.Info("olrel host ready", "peer_id", node.Host.ID().String(), "addrs", node.AddrStrings())

	if err := node.DialAndPing(ctx, log, connect); err != nil {
		return err
	}

	<-ctx.Done()
	log.Info("olrel shutting down")
	return nil
}
