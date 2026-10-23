package app

import (
	"path/filepath"
	"testing"
)

func TestExampleConfigsLoad(t *testing.T) {
	for _, name := range []string{"tcenter.example.yaml", "tcenter.compose.yaml"} {
		path := filepath.Join("..", "..", "..", "deploy", "center", "configs", name)
		cfg, err := LoadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(cfg.Listen) == 0 || cfg.HTTPListen == "" {
			t.Fatalf("%s: missing defaults: %+v", name, cfg)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("%s validate: %v", name, err)
		}
	}
}
