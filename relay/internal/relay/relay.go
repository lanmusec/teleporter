package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/config"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
)

// LimitsConfig holds local resource parameters; region and quotas
// (MaxReservations, circuit limits) are pushed by the center (NodeConfig) and
// are no longer configured locally or self-reported.
type LimitsConfig struct {
	MaxCircuits    int             `yaml:"max_circuits"`
	ReservationTTL config.Duration `yaml:"reservation_ttl"`
	BufferSize     int             `yaml:"buffer_size"`
}

type Config struct {
	Listen            []string        `yaml:"listen"`
	IdentityKey       string          `yaml:"identity_key"`
	PrivateNetworkKey string          `yaml:"private_network_key"`
	TcenterEndpoints  []string        `yaml:"tcenter_endpoints"`
	RegisterInterval  config.Duration `yaml:"register_interval"`
	// AnnounceAddrs holds explicit external advertisement addresses (set the
	// public address behind NAT or a cloud EIP). When set, they are reported
	// as-is; when empty, non-loopback listen addresses are reported.
	AnnounceAddrs []string     `yaml:"announce_addrs"`
	Limits        LimitsConfig `yaml:"limits"`
	Log           config.Log   `yaml:"log"`
}

type file struct {
	Trelay Config `yaml:"trelay"`
}

func DefaultConfig() *Config {
	return &Config{
		Listen:           []string{"/ip4/0.0.0.0/udp/4001/quic-v1"},
		RegisterInterval: config.Duration(30 * time.Second),
		Limits: LimitsConfig{
			MaxCircuits:    16,
			ReservationTTL: config.Duration(time.Hour),
			BufferSize:     2048,
		},
		Log: config.Log{Level: "info"},
	}
}

func LoadFile(path string) (*Config, error) {
	f := file{Trelay: *DefaultConfig()}
	if err := config.Load(path, &f); err != nil {
		return nil, err
	}
	return &f.Trelay, nil
}

func (c *Config) Validate() error {
	if len(c.Listen) == 0 {
		return errors.New("listen: at least one multiaddr is required")
	}
	if c.IdentityKey == "" {
		return errors.New("identity_key: required")
	}
	if len(c.TcenterEndpoints) == 0 {
		return errors.New("tcenter_endpoints: at least one endpoint is required")
	}
	for _, s := range c.AnnounceAddrs {
		addr, err := ma.NewMultiaddr(s)
		if err != nil {
			return fmt.Errorf("announce_addrs: invalid multiaddr %q: %w", s, err)
		}
		if !p2p.IsAdvertisableAddr(addr) {
			return fmt.Errorf("announce_addrs: %q is loopback or unspecified; configure the public address", s)
		}
	}
	if c.RegisterInterval.D() <= 0 {
		return errors.New("register_interval: must be positive")
	}
	if c.Limits.MaxCircuits <= 0 {
		return errors.New("limits.max_circuits: must be positive")
	}
	if c.Limits.ReservationTTL.D() <= 0 {
		return errors.New("limits.reservation_ttl: must be positive")
	}
	if c.Limits.BufferSize <= 0 {
		return errors.New("limits.buffer_size: must be positive")
	}
	return nil
}

// advertisedAddrs returns the external advertisement addresses: explicit
// announce_addrs take precedence; otherwise loopback/unspecified addresses are
// filtered out of the listen addresses. It errors when no usable address
// exists, avoiding reporting unreachable addresses to the center.
func advertisedAddrs(cfg *Config, hostAddrs []ma.Multiaddr) ([]string, error) {
	if len(cfg.AnnounceAddrs) > 0 {
		return append([]string(nil), cfg.AnnounceAddrs...), nil
	}
	seen := make(map[string]struct{}, len(hostAddrs))
	out := make([]string, 0, len(hostAddrs))
	for _, addr := range hostAddrs {
		if !p2p.IsAdvertisableAddr(addr) {
			continue
		}
		s := addr.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("no non-loopback address to advertise; set announce_addrs to the public address")
	}
	return out, nil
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

	adv, err := advertisedAddrs(cfg, node.Host.Addrs())
	if err != nil {
		return err
	}
	log.Info("trelay host ready",
		"peer_id", node.Host.ID().String(),
		"addrs", node.AddrStrings(),
		"announce_addrs", adv,
	)

	if err := node.DialAndPing(ctx, log, connect); err != nil {
		return err
	}

	// Relay configuration is center-authoritative and cannot bootstrap locally:
	// first register with tcenter (reporting addresses only) to obtain the
	// config, then build the relay service from it. If the center is
	// unreachable, startup fails rather than silently using local values.
	client, err := regclient.New(node.Host, cfg.TcenterEndpoints, log)
	if err != nil {
		return err
	}
	rc, err := firstRegister(ctx, client, cfg, node, log)
	if err != nil {
		return err
	}
	log.Info("relay config adopted from tcenter",
		"region", rc.Region,
		"max_reservations", rc.MaxReservations,
		"circuit_duration_sec", rc.CircuitDurationSec,
		"circuit_data_bytes", rc.CircuitDataBytes,
		"circuit_unlimited", rc.CircuitDurationSec == 0 && rc.CircuitDataBytes == 0,
	)

	relaySvc, err := newRelayService(node.Host, rc, cfg.Limits)
	if err != nil {
		return err
	}
	defer relaySvc.Close()

	log.Info("trelay relay service ready", "region", rc.Region, "max_reservations", rc.MaxReservations)

	go registerLoop(ctx, client, cfg, node, rc, log)

	<-ctx.Done()
	log.Info("trelay shutting down")
	return nil
}

// firstRegister blocks until the first registration succeeds or ctx is done.
func firstRegister(ctx context.Context, client *regclient.Client, cfg *Config, node *p2p.Node, log *slog.Logger) (*protocol.NodeConfig, error) {
	backoff := time.Second
	for ctx.Err() == nil {
		addrs, err := advertisedAddrs(cfg, node.Host.Addrs())
		if err != nil {
			return nil, err
		}
		rc, err := client.RegisterRelay(ctx, addrs)
		if err == nil {
			return rc, nil
		}
		log.Warn("relay register failed", "err", err, "retry_in", backoff.String())
		if !sleepCtx(ctx, backoff) {
			break
		}
		backoff = min(backoff*2, 30*time.Second)
	}
	return nil, ctx.Err()
}

// newRelayService builds the relay service from the center config
// (quotas/circuit limits) plus local resource parameters. It constructs the
// service directly, bypassing the "publicly reachable" gate in
// libp2p.EnableRelayService: whether to serve externally is a deployment
// decision, and tests/intranet environments behind NAT must be able to run.
// WithResources replaces the whole resource set, so start from DefaultResources
// and override (fields left at 0 reject all reservations).
func newRelayService(h host.Host, rc *protocol.NodeConfig, lim LimitsConfig) (*relayv2.Relay, error) {
	if rc.MaxReservations == 0 {
		return nil, errors.New("center relay config invalid: max_reservations is 0")
	}
	limit, err := circuitLimit(rc.CircuitDurationSec, rc.CircuitDataBytes)
	if err != nil {
		return nil, fmt.Errorf("center relay config invalid: %w", err)
	}
	res := relayv2.DefaultResources()
	res.MaxReservations = int(rc.MaxReservations)
	res.MaxCircuits = lim.MaxCircuits
	res.ReservationTTL = lim.ReservationTTL.D()
	res.BufferSize = lim.BufferSize
	res.Limit = limit
	return relayv2.New(h, relayv2.WithResources(res))
}

// circuitLimit converts the center config into a libp2p per-circuit limit;
// 0/0 means unlimited. Note that libp2p treats Limit == nil as unlimited: a
// non-nil RelayLimit immediately sets a deadline and restricts forwarded data
// to 0 even when its fields are 0, so a zero-value struct cannot express
// "unlimited" here. Duration and data also cannot be disabled individually, so
// non-0/0 values must have both fields positive.
func circuitLimit(durationSec uint32, dataBytes uint64) (*relayv2.RelayLimit, error) {
	if durationSec == 0 && dataBytes == 0 {
		return nil, nil
	}
	if durationSec == 0 || dataBytes == 0 {
		return nil, errors.New("circuit_duration_sec and circuit_data_bytes must both be 0 (unlimited) or both positive")
	}
	if dataBytes > math.MaxInt64 {
		return nil, errors.New("circuit_data_bytes is too large")
	}
	return &relayv2.RelayLimit{
		Duration: time.Duration(durationSec) * time.Second,
		Data:     int64(dataBytes),
	}, nil
}

// registerLoop periodically registers with the registry (registration renews;
// failures retry with backoff) and responds to center config changes: region is
// applied immediately from center storage (registration value), while quotas
// (reservations/circuit limits) are relay service constructor parameters, so
// changes prompt a restart.
func registerLoop(ctx context.Context, client *regclient.Client, cfg *Config, node *p2p.Node, first *protocol.NodeConfig, log *slog.Logger) {
	current := first
	backoff := time.Second
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(cfg.RegisterInterval.D()):
		}

		addrs, aerr := advertisedAddrs(cfg, node.Host.Addrs())
		if aerr != nil {
			log.Warn("relay advertise addrs unavailable", "err", aerr, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		rc, err := client.RegisterRelay(ctx, addrs)
		if err != nil {
			log.Warn("relay register failed", "err", err, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second

		if rc.Region != current.Region {
			log.Info("relay region updated by center", "old", current.Region, "new", rc.Region)
		}
		if rc.MaxReservations != current.MaxReservations ||
			rc.CircuitDurationSec != current.CircuitDurationSec ||
			rc.CircuitDataBytes != current.CircuitDataBytes {
			log.Warn("relay quota changed by center: restart required to apply",
				"old_max_reservations", current.MaxReservations, "new_max_reservations", rc.MaxReservations,
				"old_circuit_duration_sec", current.CircuitDurationSec, "new_circuit_duration_sec", rc.CircuitDurationSec,
				"old_circuit_data_bytes", current.CircuitDataBytes, "new_circuit_data_bytes", rc.CircuitDataBytes)
		}
		current = rc
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
