package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lanmusec/teleporter/shared/regclient"
)

func TestLoadFileAppliesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tgateway.yaml")
	content := `
tgateway:
  enroll_token: tp-enr-test
  identity_key: /tmp/tgateway.key
  tcenter_endpoints:
    - /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWPlaceholder
  egress_cidrs:
    - 192.168.1.0/24
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Proxy.MaxStreams != 256 || cfg.Proxy.IdleTimeoutSec != 300 || !cfg.Proxy.UDPEnabled {
		t.Fatalf("proxy defaults not applied: %+v", cfg.Proxy)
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
		c.IdentityKey = "/tmp/tgateway.key"
		c.TcenterEndpoints = []string{"/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWPlaceholder"}
		c.EgressCIDRs = []string{"192.168.1.0/24"}
		return c
	}

	// 无 token 且无缓存 → 拒绝
	c := base()
	c.StateCache = filepath.Join(t.TempDir(), "state.json")
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "enroll_token") {
		t.Fatalf("validate = %v, want enroll_token error", err)
	}

	// 无 token 但有缓存（曾入网）→ 放行（重启凭 known_peers 免 token）
	if err := saveStateCache(c.StateCache, &regclient.State{Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("validate with cache = %v, want nil", err)
	}

	// 有 token → 放行（无论有无缓存）
	c2 := base()
	c2.EnrollToken = "tp-enr-x"
	if err := c2.Validate(); err != nil {
		t.Fatalf("validate with token = %v, want nil", err)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "gateway", "configs", "tgateway.example.yaml")
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.EgressCIDRs) == 0 || cfg.Proxy.MaxStreams == 0 || cfg.Proxy.IdleTimeoutSec == 0 {
		t.Fatalf("example config missing proxy fields: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("example config invalid: %v", err)
	}
}
