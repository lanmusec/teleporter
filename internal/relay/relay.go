package relay

import (
	"context"
	"errors"
	"log/slog"

	"github.com/njarr/overlink/internal/config"
)

type Config struct {
	Listen         []string   `yaml:"listen"`
	IdentityKey    string     `yaml:"identity_key"`
	OlregEndpoints []string   `yaml:"olreg_endpoints"`
	Log            config.Log `yaml:"log"`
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
	var f file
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

func Run(ctx context.Context, cfg *Config, log *slog.Logger) error {
	log.Info("olrel starting", "listen", cfg.Listen, "olreg_endpoints", len(cfg.OlregEndpoints))
	<-ctx.Done()
	log.Info("olrel shutting down")
	return nil
}
