package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFileAppliesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "olgw.yaml")
	content := `
olgw:
  identity_key: /tmp/olgw.key
  olreg_endpoints:
    - /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWPlaceholder
  reachable_subnets:
    - 192.168.1.0/24
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.TUN.Name != "tun0" || cfg.TUN.MTU != 1350 {
		t.Fatalf("tun defaults not applied: %+v", cfg.TUN)
	}
	if len(cfg.Listen) == 0 {
		t.Fatal("listen default not applied")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}
