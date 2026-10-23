package relay

import (
	"slices"
	"strings"
	"testing"

	ma "github.com/multiformats/go-multiaddr"
)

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
