package app

import (
	"os"
	"path/filepath"
	"strings"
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

func TestConfigAccessGrantRealAccessKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	cfg, err := LoadFile(write("new.yaml", "tcenter:\n  overlay:\n    access_grant_real_access: false\n"))
	if err != nil {
		t.Fatalf("access_grant_real_access rejected: %v", err)
	}
	if cfg.Overlay.AccessGrantRealAccess {
		t.Fatal("access_grant_real_access = true, want false")
	}

	_, err = LoadFile(write("old.yaml", "tcenter:\n  overlay:\n    target_real_access: true\n"))
	if err == nil || !strings.Contains(err.Error(), "target_real_access") {
		t.Fatalf("legacy target_real_access error = %v, want unknown field", err)
	}
}
