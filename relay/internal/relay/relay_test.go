package relay

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	ma "github.com/multiformats/go-multiaddr"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/config"
)

// circuitLimit must use nil for unlimited: libp2p turns a non-nil zero-value
// Limit into an immediate deadline that forwards 0 bytes, the opposite of
// "unlimited".
func TestCircuitLimit(t *testing.T) {
	limit, err := circuitLimit(0, 0)
	if err != nil || limit != nil {
		t.Fatalf("circuitLimit(0, 0) = %+v, %v; want nil, nil", limit, err)
	}

	limit, err = circuitLimit(120, 1<<20)
	if err != nil {
		t.Fatalf("circuitLimit(120, 1MiB): %v", err)
	}
	if limit == nil || limit.Duration != 120*time.Second || limit.Data != 1<<20 {
		t.Fatalf("circuitLimit(120, 1MiB) = %+v, want duration=120s data=1MiB", limit)
	}

	for _, tc := range []struct {
		duration uint32
		data     uint64
	}{
		{0, 1},
		{1, 0},
	} {
		if limit, err := circuitLimit(tc.duration, tc.data); err == nil || limit != nil {
			t.Fatalf("circuitLimit(%d, %d) = %+v, %v; want error", tc.duration, tc.data, limit, err)
		}
	}
	if _, err := circuitLimit(1, math.MaxInt64+1); err == nil {
		t.Fatal("circuitLimit accepted data larger than int64")
	}
}

func TestNewRelayServiceCircuitLimits(t *testing.T) {
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		t.Fatalf("create host: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	lim := LimitsConfig{
		MaxCircuits:    16,
		ReservationTTL: config.Duration(time.Hour),
		BufferSize:     2048,
	}

	svc, err := newRelayService(h, &proto.NodeConfig{MaxReservations: 8}, lim)
	if err != nil {
		t.Fatalf("newRelayService(0/0): %v", err)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("close relay service: %v", err)
	}

	if _, err := newRelayService(h,
		&proto.NodeConfig{MaxReservations: 8, CircuitDataBytes: 1}, lim); err == nil {
		t.Fatal("newRelayService accepted a single circuit limit")
	}
}

func baseConfig() *Config {
	cfg := DefaultConfig()
	cfg.IdentityKey = "/tmp/trelay.key"
	cfg.TcenterEndpoints = []string{"/ip4/203.0.113.1/udp/4001/quic-v1/p2p/12D3KooWTest"}
	return cfg
}

func TestValidateAnnounceAddrs(t *testing.T) {
	cases := []struct {
		name    string
		addrs   []string
		wantErr string
	}{
		{name: "empty"},
		{name: "public ipv4", addrs: []string{"/ip4/203.0.113.10/udp/4002/quic-v1"}},
		{name: "public dns", addrs: []string{"/dns4/relay.example.com/udp/4002/quic-v1"}},
		{
			name:    "loopback",
			addrs:   []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
			wantErr: "loopback",
		},
		{
			name:    "ipv6 loopback",
			addrs:   []string{"/ip6/::1/udp/4002/quic-v1"},
			wantErr: "loopback",
		},
		{
			name:    "unspecified",
			addrs:   []string{"/ip4/0.0.0.0/udp/4002/quic-v1"},
			wantErr: "loopback or unspecified",
		},
		{
			name:    "invalid multiaddr",
			addrs:   []string{"not-a-multiaddr"},
			wantErr: "invalid multiaddr",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseConfig()
			cfg.AnnounceAddrs = tc.addrs
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestAdvertisedAddrs(t *testing.T) {
	parse := func(t *testing.T, s string) ma.Multiaddr {
		t.Helper()
		addr, err := ma.NewMultiaddr(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		return addr
	}
	const (
		public   = "/ip4/203.0.113.10/udp/4002/quic-v1"
		public6  = "/ip6/2001:db8::10/udp/4002/quic-v1"
		privateA = "/ip4/10.0.0.5/udp/4002/quic-v1"
		loop4    = "/ip4/127.0.0.1/udp/4002/quic-v1"
		loop6    = "/ip6/::1/udp/4002/quic-v1"
		any      = "/ip4/0.0.0.0/udp/4002/quic-v1"
	)

	t.Run("explicit announce wins", func(t *testing.T) {
		cfg := baseConfig()
		cfg.AnnounceAddrs = []string{public, public6}
		got, err := advertisedAddrs(cfg, []ma.Multiaddr{
			parse(t, loop4),
			parse(t, privateA),
		})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{public, public6}
		if !slices.Equal(got, want) {
			t.Fatalf("advertisedAddrs() = %v, want %v", got, want)
		}
	})

	t.Run("filters loopback and unspecified fallback addrs", func(t *testing.T) {
		cfg := baseConfig()
		got, err := advertisedAddrs(cfg, []ma.Multiaddr{
			parse(t, loop4),
			parse(t, loop6),
			parse(t, any),
			parse(t, privateA),
			parse(t, public),
			parse(t, public),
		})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{privateA, public}
		if !slices.Equal(got, want) {
			t.Fatalf("advertisedAddrs() = %v, want %v", got, want)
		}
	})

	t.Run("errors when no advertisable addr remains", func(t *testing.T) {
		cfg := baseConfig()
		_, err := advertisedAddrs(cfg, []ma.Multiaddr{
			parse(t, loop4),
			parse(t, loop6),
			parse(t, any),
		})
		if err == nil || !strings.Contains(err.Error(), "no non-loopback address to advertise") {
			t.Fatalf("advertisedAddrs() err = %v, want no-address error", err)
		}
	})
}
