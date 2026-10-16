package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/njarr/overlink/internal/regclient"
)

func TestLoadFileAppliesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "olgw.yaml")
	content := `
olgw:
  enroll_token: ol-enr-test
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

// TestValidateEnrollmentGate 无 token 且无本地状态缓存（从未入网）→ 拒绝启动。
func TestValidateEnrollmentGate(t *testing.T) {
	base := func() *Config {
		c := DefaultConfig()
		c.IdentityKey = "/tmp/olgw.key"
		c.OlregEndpoints = []string{"/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWPlaceholder"}
		c.ReachableSubnets = []string{"192.168.1.0/24"}
		return c
	}

	// 无 token 且无缓存 → 拒绝
	c := base()
	c.ACLFile = filepath.Join(t.TempDir(), "state.json")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "enroll_token") {
		t.Fatalf("validate = %v, want enroll_token error", err)
	}

	// 无 token 但有缓存（曾入网）→ 放行（重启凭 known_peers 免 token）
	if err := saveStateCache(c.ACLFile, &regclient.State{Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("validate with cache = %v, want nil", err)
	}

	// 有 token → 放行（无论有无缓存）
	c2 := base()
	c2.EnrollToken = "ol-enr-x"
	if err := c2.Validate(); err != nil {
		t.Fatalf("validate with token = %v, want nil", err)
	}
}
