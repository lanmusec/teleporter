package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/shared/config"
	"github.com/lanmusec/teleporter/shared/overlayaddr"
)

// Config is the tgateway configuration. It is strict YAML: unknown keys are
// rejected so a removed proxy field cannot be silently ignored.
type Config struct {
	EnrollToken       string   `yaml:"enroll_token"`
	IdentityKey       string   `yaml:"identity_key"`
	Listen            []string `yaml:"listen"`
	PrivateNetworkKey string   `yaml:"private_network_key"`

	TcenterEndpoints []string `yaml:"tcenter_endpoints"`
	Region           string   `yaml:"region"`
	RealPrefixes     []string `yaml:"real_prefixes"`

	LanIface    string `yaml:"lan_iface"`
	SnatAddress string `yaml:"snat_address"`

	TUN      TUNConfig      `yaml:"tun"`
	Relay    RelayConfig    `yaml:"relay"`
	Sync     SyncConfig     `yaml:"sync"`
	Policy   PolicyConfig   `yaml:"policy"`
	SiteMesh SiteMeshConfig `yaml:"site_mesh"`
	Direct   DirectConfig   `yaml:"direct"`

	StateCache    string     `yaml:"state_cache"`
	MetricsListen string     `yaml:"metrics_listen"`
	HealthListen  string     `yaml:"health_listen"`
	Log           config.Log `yaml:"log"`
}

type TUNConfig struct {
	Name string `yaml:"name"`
	MTU  int    `yaml:"mtu"`
}

type RelayConfig struct {
	// Addrs optionally pins relay full multiaddrs (including /p2p/<relay-id>).
	// Empty means discover via the center list_relays RPC.
	Addrs             []string        `yaml:"addrs"`
	Region            string          `yaml:"region"`
	MaxReservations   int             `yaml:"max_reservations"`
	DiscoveryInterval config.Duration `yaml:"discovery_interval"`
	HealthInterval    config.Duration `yaml:"health_interval"`
}

type SyncConfig struct {
	Wait          config.Duration `yaml:"wait"`
	RetryInterval config.Duration `yaml:"retry_interval"`
}

type PolicyConfig struct {
	// MaxStale is reserved for the control-plane outage cache policy. v1 keeps
	// the last successfully applied ACL indefinitely when zero.
	MaxStale config.Duration `yaml:"max_stale"`
}

// SiteMeshConfig controls transparent LAN-to-LAN routing between gateways of
// the same network. It is Linux-only and disabled by default so a gateway can
// be upgraded without joining the site mesh.
type SiteMeshConfig struct {
	Enabled        bool            `yaml:"enabled"`
	ConnectTimeout config.Duration `yaml:"connect_timeout"`
	MinBackoff     config.Duration `yaml:"min_backoff"`
	MaxBackoff     config.Duration `yaml:"max_backoff"`
	QueueSize      int             `yaml:"queue_size"`
}

// DirectConfig enables opportunistic DCUtR direct data paths. Relay remains the
// fallback. With a private-network PSK, QUIC is unavailable and direct mode is
// disabled unless psk_allowed is explicitly set (TCP hole punching only).
type DirectConfig struct {
	Enabled           bool            `yaml:"enabled"`
	PSKAllowed        bool            `yaml:"psk_allowed"`
	MigrationCooldown config.Duration `yaml:"migration_cooldown"`
}

type file struct {
	Tgateway Config `yaml:"tgateway"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen: []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		TUN: TUNConfig{
			Name: "tpgw0",
			MTU:  1350,
		},
		Relay: RelayConfig{
			MaxReservations:   8,
			DiscoveryInterval: config.Duration(60 * time.Second),
			HealthInterval:    config.Duration(20 * time.Second),
		},
		Sync: SyncConfig{
			Wait:          config.Duration(5 * time.Second),
			RetryInterval: config.Duration(time.Second),
		},
		SiteMesh: SiteMeshConfig{
			ConnectTimeout: config.Duration(10 * time.Second),
			MinBackoff:     config.Duration(time.Second),
			MaxBackoff:     config.Duration(30 * time.Second),
			QueueSize:      256,
		},
		Direct: DirectConfig{
			Enabled:           true,
			MigrationCooldown: config.Duration(30 * time.Second),
		},
		StateCache:    "/var/lib/teleporter/tgateway-state.json",
		MetricsListen: "127.0.0.1:9102",
		HealthListen:  "127.0.0.1:9103",
		Log:           config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Tgateway: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Tgateway, nil
}

// EffectiveDirect reports whether DCUtR direct paths are enabled. A private
// network PSK disables them unless psk_allowed is explicitly set because QUIC
// is unavailable and only TCP hole punching remains.
func (c *Config) EffectiveDirect() bool {
	if !c.Direct.Enabled {
		return false
	}
	if strings.TrimSpace(c.PrivateNetworkKey) != "" && !c.Direct.PSKAllowed {
		return false
	}
	return true
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.IdentityKey) == "" {
		return errors.New("identity_key: required")
	}
	if len(c.Listen) == 0 {
		return errors.New("listen: at least one multiaddr is required")
	}
	for _, s := range c.Listen {
		if _, err := ma.NewMultiaddr(s); err != nil {
			return fmt.Errorf("listen: invalid multiaddr %q: %w", s, err)
		}
	}
	if len(c.TcenterEndpoints) == 0 {
		return errors.New("tcenter_endpoints: at least one endpoint is required")
	}
	for _, s := range c.TcenterEndpoints {
		if _, err := peer.AddrInfoFromString(s); err != nil {
			return fmt.Errorf("tcenter_endpoints: invalid endpoint %q (need /p2p/<peer-id>): %w", s, err)
		}
	}
	if _, err := c.ParsedRealPrefixes(); err != nil {
		return err
	}
	if strings.TrimSpace(c.LanIface) == "" {
		return errors.New("lan_iface: required")
	}
	if c.SnatAddress != "" {
		addr, err := netip.ParseAddr(c.SnatAddress)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("snat_address: %q is not an IPv4 address", c.SnatAddress)
		}
	}
	if strings.TrimSpace(c.TUN.Name) == "" || len(c.TUN.Name) > 15 {
		return errors.New("tun.name: required and at most 15 characters")
	}
	if c.TUN.MTU < 576 || c.TUN.MTU > 9000 {
		return fmt.Errorf("tun.mtu: %d outside [576,9000]", c.TUN.MTU)
	}
	if c.Relay.MaxReservations < 0 {
		return errors.New("relay.max_reservations: must be >= 0")
	}
	for _, raw := range c.Relay.Addrs {
		if _, err := peer.AddrInfoFromString(raw); err != nil {
			return fmt.Errorf("relay.addrs: %q must include /p2p/<relay-id>: %w", raw, err)
		}
	}
	if c.Relay.DiscoveryInterval.D() <= 0 {
		return errors.New("relay.discovery_interval: must be positive")
	}
	if c.Relay.HealthInterval.D() <= 0 {
		return errors.New("relay.health_interval: must be positive")
	}
	if c.Sync.Wait.D() < 0 || c.Sync.Wait.D() > 15*time.Second {
		return errors.New("sync.wait: must be within [0,15s]")
	}
	if c.Sync.RetryInterval.D() <= 0 {
		return errors.New("sync.retry_interval: must be positive")
	}
	if c.Policy.MaxStale.D() < 0 {
		return errors.New("policy.max_stale: must be >= 0")
	}
	if c.SiteMesh.Enabled {
		if c.SiteMesh.ConnectTimeout.D() <= 0 {
			return errors.New("site_mesh.connect_timeout: must be positive")
		}
		if c.SiteMesh.MinBackoff.D() <= 0 {
			return errors.New("site_mesh.min_backoff: must be positive")
		}
		if c.SiteMesh.MaxBackoff.D() < c.SiteMesh.MinBackoff.D() {
			return errors.New("site_mesh.max_backoff: must be >= min_backoff")
		}
		if c.SiteMesh.QueueSize <= 0 || c.SiteMesh.QueueSize > 4096 {
			return errors.New("site_mesh.queue_size: must be within [1,4096]")
		}
	}
	if c.Direct.MigrationCooldown.D() < time.Second || c.Direct.MigrationCooldown.D() > 10*time.Minute {
		return errors.New("direct.migration_cooldown: must be within [1s,10m]")
	}
	if strings.TrimSpace(c.StateCache) == "" {
		return errors.New("state_cache: required")
	}
	return nil
}

// ParsedRealPrefixes validates, normalizes, and checks overlap.
func (c *Config) ParsedRealPrefixes() ([]netip.Prefix, error) {
	if len(c.RealPrefixes) == 0 {
		return nil, errors.New("real_prefixes: at least one prefix is required")
	}
	out := make([]netip.Prefix, 0, len(c.RealPrefixes))
	for _, raw := range c.RealPrefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("real_prefixes: %q: %w", raw, err)
		}
		p, err = overlayaddr.NormalizeReal("real_prefixes", p)
		if err != nil {
			return nil, err
		}
		for _, existing := range out {
			if p.Overlaps(existing) {
				return nil, fmt.Errorf("real_prefixes: %s overlaps %s", p, existing)
			}
		}
		out = append(out, p)
	}
	return out, nil
}
