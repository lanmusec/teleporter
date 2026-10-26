package datapath

import (
	"net/netip"
	"strings"
	"testing"
)

func TestNormalizeSitePrefixesAcceptsSortedUnique(t *testing.T) {
	sites := []SitePrefix{
		{PeerID: "b", Prefix: netip.MustParsePrefix("10.2.0.0/24"), Mode: SiteModeReal},
		{PeerID: "a", Prefix: netip.MustParsePrefix("10.1.0.0/16"), Mode: SiteModeReal},
		{PeerID: "v", Prefix: netip.MustParsePrefix("100.72.0.0/24"), Mode: SiteModeVirtual},
	}
	got, err := normalizeSitePrefixes(sites,
		[]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
		[]netip.Addr{netip.MustParseAddr("100.64.0.10")})
	if err != nil {
		t.Fatalf("normalizeSitePrefixes: %v", err)
	}
	want := []sitePlan{
		{peerID: "a", prefix: netip.MustParsePrefix("10.1.0.0/16"), mode: SiteModeReal},
		{peerID: "b", prefix: netip.MustParsePrefix("10.2.0.0/24"), mode: SiteModeReal},
		{peerID: "v", prefix: netip.MustParsePrefix("100.72.0.0/24"), mode: SiteModeVirtual},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
}

func TestNormalizeSitePrefixesRejectsOverlaps(t *testing.T) {
	localReal := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	localVirtual := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}
	tests := []struct {
		name   string
		sites  []SitePrefix
		active []netip.Addr
		want   string
	}{
		{
			name:  "local real",
			sites: []SitePrefix{{PeerID: "a", Prefix: netip.MustParsePrefix("192.168.1.128/25"), Mode: SiteModeReal}},
			want:  "overlaps local real prefix",
		},
		{
			name:  "local virtual",
			sites: []SitePrefix{{PeerID: "a", Prefix: netip.MustParsePrefix("100.64.1.0/24"), Mode: SiteModeReal}},
			want:  "overlaps local virtual prefix",
		},
		{
			name: "remote site",
			sites: []SitePrefix{
				{PeerID: "a", Prefix: netip.MustParsePrefix("10.1.0.0/16"), Mode: SiteModeReal},
				{PeerID: "b", Prefix: netip.MustParsePrefix("10.1.2.0/24"), Mode: SiteModeReal},
			},
			want: "overlaps remote site prefix",
		},
		{
			name:  "invalid real prefix",
			sites: []SitePrefix{{PeerID: "a", Prefix: netip.MustParsePrefix("10.1.0.0/31"), Mode: SiteModeReal}},
			want:  "site real prefix",
		},
		{
			name:  "invalid virtual prefix",
			sites: []SitePrefix{{PeerID: "a", Prefix: netip.MustParsePrefix("100.72.0.0/31"), Mode: SiteModeVirtual}},
			want:  "site virtual prefix",
		},
		{
			name:  "invalid mode",
			sites: []SitePrefix{{PeerID: "a", Prefix: netip.MustParsePrefix("10.1.0.0/24"), Mode: "auto"}},
			want:  "invalid site mode",
		},
		{
			name:   "client vip",
			active: []netip.Addr{netip.MustParseAddr("10.3.0.20")},
			sites:  []SitePrefix{{PeerID: "a", Prefix: netip.MustParsePrefix("10.3.0.0/24"), Mode: SiteModeReal}},
			want:   "overlaps active client VIP",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := normalizeSitePrefixes(tt.sites, localReal, localVirtual, tt.active)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestNormalizeLocalPrefixesModes(t *testing.T) {
	pairs := []prefixMapping{
		{real: netip.MustParsePrefix("192.168.121.0/24"), virtual: netip.MustParsePrefix("10.241.0.0/24")},
		{real: netip.MustParsePrefix("192.168.122.0/24"), virtual: netip.MustParsePrefix("10.242.0.0/24")},
	}
	got, err := normalizeLocalPrefixes([]LocalPrefix{
		{Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.242.0.0/24"), Mode: SiteModeVirtual},
		{Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"), Mode: SiteModeReal},
	}, pairs)
	if err != nil {
		t.Fatalf("normalizeLocalPrefixes: %v", err)
	}
	if len(got) != 2 || got[0].Real != pairs[0].real || got[1].Mode != SiteModeVirtual {
		t.Fatalf("got %+v", got)
	}
}

func TestNormalizeLocalPrefixesRejectsInvalid(t *testing.T) {
	pairs := []prefixMapping{
		{real: netip.MustParsePrefix("192.168.121.0/24"), virtual: netip.MustParsePrefix("10.241.0.0/24")},
		{real: netip.MustParsePrefix("192.168.122.0/24"), virtual: netip.MustParsePrefix("10.242.0.0/24")},
	}
	tests := []struct {
		name  string
		local []LocalPrefix
		want  string
	}{
		{
			name: "partial",
			local: []LocalPrefix{{
				Real:    netip.MustParsePrefix("192.168.121.0/24"),
				Virtual: netip.MustParsePrefix("10.241.0.0/24"), Mode: SiteModeReal,
			}},
			want: "cover 1 prefixes",
		},
		{
			name: "wrong virtual",
			local: []LocalPrefix{
				{Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.242.0.0/24"), Mode: SiteModeReal},
				{Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"), Mode: SiteModeReal},
			},
			want: "does not match mapping",
		},
		{
			name: "bad mode",
			local: []LocalPrefix{
				{Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"), Mode: "auto"},
				{Real: netip.MustParsePrefix("192.168.122.0/24"), Virtual: netip.MustParsePrefix("10.242.0.0/24"), Mode: SiteModeReal},
			},
			want: "invalid site mode",
		},
		{
			name: "unmapped real",
			local: []LocalPrefix{
				{Real: netip.MustParsePrefix("192.168.121.0/24"), Virtual: netip.MustParsePrefix("10.241.0.0/24"), Mode: SiteModeReal},
				{Real: netip.MustParsePrefix("192.168.123.0/24"), Virtual: netip.MustParsePrefix("10.243.0.0/24"), Mode: SiteModeReal},
			},
			want: "not in the center mappings",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := normalizeLocalPrefixes(tt.local, pairs)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}
