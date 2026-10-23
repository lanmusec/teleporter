package p2p

import (
	"testing"

	ma "github.com/multiformats/go-multiaddr"
)

func TestIsAdvertisableAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"/ip4/127.0.0.1/udp/4001/quic-v1", false},
		{"/ip4/127.10.20.30/tcp/4001", false},
		{"/ip4/0.0.0.0/udp/4001/quic-v1", false},
		{"/ip6/::1/udp/4001/quic-v1", false},
		{"/ip6/::/udp/4001/quic-v1", false},
		{"/ip4/10.0.0.5/udp/4001/quic-v1", true},
		{"/ip4/203.0.113.10/udp/4001/quic-v1", true},
		{"/ip6/2001:db8::1/udp/4001/quic-v1", true},
		{"/dns4/relay.example.com/udp/4001/quic-v1", true},
		{"/dns6/relay.example.com/udp/4001/quic-v1", true},
	}
	for _, tc := range cases {
		addr, err := ma.NewMultiaddr(tc.addr)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.addr, err)
		}
		if got := IsAdvertisableAddr(addr); got != tc.want {
			t.Errorf("IsAdvertisableAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}
