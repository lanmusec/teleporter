package registry

import (
	"context"
	"errors"
	"log/slog"

	"github.com/njarr/overlink/internal/config"
)

type Config struct {
	Listen      []string   `yaml:"listen"`
	IdentityKey string     `yaml:"identity_key"`
	Log         config.Log `yaml:"log"`
}

type file struct {
	Olreg Config `yaml:"olreg"`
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
	return &f.Olreg, nil
}

func (c *Config) Validate() error {
	if len(c.Listen) == 0 {
		return errors.New("listen: at least one multiaddr is required")
	}
	if c.IdentityKey == "" {
		return errors.New("identity_key: required")
	}
	return nil
}

func Run(ctx context.Context, cfg *Config, log *slog.Logger) error {
	log.Info("olreg starting", "listen", cfg.Listen)
	<-ctx.Done()
	log.Info("olreg shutting down")
	return nil
}
