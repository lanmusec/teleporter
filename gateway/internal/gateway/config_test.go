package gateway

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/shared/config"
)

func minimalConfig() *Config {
	c := DefaultConfig()
	c.IdentityKey = "/tmp/tgateway.key"
	c.TcenterEndpoints = []string{"/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWLDeNDaaWFQUVcZPCbGKtvcZcJ55LG6p1xt1AE1DHQqJi"}
	c.RealPrefixes = []string{"192.168.1.0/24"}
	c.LanIface = "eth0"
	c.SnatAddress = "192.168.1.10"
	return c
}

func TestConfigValidate(t *testing.T) {
	c := minimalConfig()
	if err := c.Validate(); err != nil {
		t.Fatalf("minimal config rejected: %v", err)
	}
	c = minimalConfig()
	c.Sync.Wait = config.Duration(0)
	if err := c.Validate(); err != nil {
		t.Fatalf("zero sync wait rejected: %v", err)
	}
}

func TestConfigRejectsInvalid(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"no identity", func(c *Config) { c.IdentityKey = "" }, "identity_key"},
		{"bad endpoint", func(c *Config) { c.TcenterEndpoints = []string{"not-an-addr"} }, "tcenter_endpoints"},
		{"no real prefixes", func(c *Config) { c.RealPrefixes = nil }, "real_prefixes"},
		{"bad real mask", func(c *Config) { c.RealPrefixes = []string{"192.168.1.0/4"} }, "real_prefixes"},
		{"overlap real", func(c *Config) { c.RealPrefixes = []string{"192.168.0.0/16", "192.168.1.0/24"} }, "overlaps"},
		{"bad snat", func(c *Config) { c.SnatAddress = "fd00::1" }, "snat_address"},
		{"bad mtu", func(c *Config) { c.TUN.MTU = 100 }, "tun.mtu"},
		{"bad relay", func(c *Config) { c.Relay.Addrs = []string{"/ip4/1.2.3.4/udp/1/quic-v1"} }, "relay.addrs"},
		{"bad wait", func(c *Config) { c.Sync.Wait = config.Duration(60 * time.Second) }, "sync.wait"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := minimalConfig()
			tt.edit(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestConfigValidateSiteMesh(t *testing.T) {
	c := minimalConfig()
	c.SiteMesh.Enabled = true
	if err := c.Validate(); err != nil {
		t.Fatalf("site mesh defaults rejected: %v", err)
	}
	c = minimalConfig()
	c.SiteMesh.QueueSize = 0
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled site mesh with queue size 0 rejected: %v", err)
	}
}

func TestConfigRejectsInvalidSiteMesh(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"zero connect timeout", func(c *Config) { c.SiteMesh.ConnectTimeout = 0 }, "site_mesh.connect_timeout"},
		{"zero min backoff", func(c *Config) { c.SiteMesh.MinBackoff = 0 }, "site_mesh.min_backoff"},
		{"max below min", func(c *Config) {
			c.SiteMesh.MinBackoff = config.Duration(5 * time.Second)
			c.SiteMesh.MaxBackoff = config.Duration(time.Second)
		}, "site_mesh.max_backoff"},
		{"zero queue", func(c *Config) { c.SiteMesh.QueueSize = 0 }, "site_mesh.queue_size"},
		{"oversized queue", func(c *Config) { c.SiteMesh.QueueSize = 4097 }, "site_mesh.queue_size"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := minimalConfig()
			c.SiteMesh.Enabled = true
			tt.edit(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestLoadFileRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/tgateway.yaml"
	body := `
tgateway:
  identity_key: /tmp/key
  tcenter_endpoints: [/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWLDeNDaaWFQUVcZPCbGKtvcZcJ55LG6p1xt1AE1DHQqJi]
  real_prefixes: [192.168.1.0/24]
  lan_iface: eth0
  proxy_enabled: true
`
	if err := writeFile(path, body); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("unknown proxy field accepted")
	}
}

func TestEffectiveDirectPSK(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.EffectiveDirect() {
		t.Fatal("direct should be enabled by default")
	}
	cfg.Direct.Enabled = false
	if cfg.EffectiveDirect() {
		t.Fatal("direct should be disabled when direct.enabled is false")
	}
	cfg.Direct.Enabled = true
	cfg.PrivateNetworkKey = "/tmp/psk.key"
	if cfg.EffectiveDirect() {
		t.Fatal("direct should be disabled under a private network by default")
	}
	cfg.Direct.PSKAllowed = true
	if !cfg.EffectiveDirect() {
		t.Fatal("direct should be allowed with psk_allowed")
	}
}

func writeFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o600)
}
