package model

import (
	"errors"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig(Config{
		SocksAddr:   "127.0.0.1:1080",
		EgressCIDRs: []string{"10.10.1.0/24", "10.10.2.7/24", "10.10.1.0/24"},
		UDPEnabled:  true,
		DNSFallback: true,
		DNSSuffixes: []string{".Corp.Local.", "corp.local", "branch.lan"},
	})
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if got, want := cfg.Config.SocksAddr, "127.0.0.1:1080"; got != want {
		t.Fatalf("socks = %q, want %q", got, want)
	}
	if got, want := len(cfg.Egress), 2; got != want {
		t.Fatalf("egress count = %d, want %d (%v)", got, want, cfg.Egress)
	}
	if got, want := cfg.Egress[1].String(), "10.10.2.0/24"; got != want {
		t.Fatalf("masked egress = %q, want %q", got, want)
	}
	if got, want := strings.Join(cfg.DNSSuffixes, ","), "corp.local,branch.lan"; got != want {
		t.Fatalf("suffixes = %q, want %q", got, want)
	}
	if !cfg.Config.UDPEnabled || !cfg.Config.DNSFallback {
		t.Fatal("boolean fields were not preserved")
	}
}

func TestParseConfigRejectsUnsafeInput(t *testing.T) {
	base := func() Config {
		return Config{SocksAddr: "127.0.0.1:1080", EgressCIDRs: []string{"10.0.0.0/16"}}
	}
	tests := []struct {
		name string
		edit func(*Config)
		code string
	}{
		{"default route", func(c *Config) { c.EgressCIDRs = []string{"0.0.0.0/0"} }, "invalid_config"},
		{"too broad", func(c *Config) { c.EgressCIDRs = []string{"10.0.0.0/7"} }, "invalid_config"},
		{"ipv6", func(c *Config) { c.EgressCIDRs = []string{"fd00::/64"} }, "invalid_config"},
		{"fake pool", func(c *Config) { c.EgressCIDRs = []string{"198.18.1.0/24"} }, "pool_conflict"},
		{"loopback", func(c *Config) { c.EgressCIDRs = []string{"127.0.1.0/24"} }, "invalid_config"},
		{"non-loopback socks", func(c *Config) { c.SocksAddr = "10.0.0.1:1080" }, "invalid_config"},
		{"service port", func(c *Config) { c.SocksAddr = "127.0.0.1:socks" }, "invalid_config"},
		{"empty egress", func(c *Config) { c.EgressCIDRs = nil }, "invalid_config"},
		{"wildcard suffix", func(c *Config) { c.DNSSuffixes = []string{"*.corp.local"} }, "invalid_config"},
		{"empty label", func(c *Config) { c.DNSSuffixes = []string{"corp..local"} }, "invalid_config"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.edit(&c)
			_, err := ParseConfig(c)
			if err == nil {
				t.Fatal("expected an error")
			}
			var e *Error
			if !errors.As(err, &e) || e.Code != tc.code {
				t.Fatalf("error = %v, want code %s", err, tc.code)
			}
		})
	}
}

func TestSuffixAndSpecialMatching(t *testing.T) {
	suffixes := []string{"corp.local"}
	if !MatchesSuffix("app.corp.local.", suffixes) {
		t.Fatal("expected suffix match")
	}
	if MatchesSuffix("evilcorp.local", suffixes) {
		t.Fatal("suffix match must respect label boundaries")
	}
	for _, name := range []string{"foo.local", "host.invalid", "a.test", "1.0.0.127.in-addr.arpa", "localhost"} {
		if !IsSpecialName(name) {
			t.Errorf("%s should be special", name)
		}
	}
	if IsSpecialName("example.com") {
		t.Fatal("public name must not be special")
	}
}

func TestErrorCode(t *testing.T) {
	if got := ErrorCode(&Error{Code: "pool_conflict"}); got != "pool_conflict" {
		t.Fatalf("code = %q", got)
	}
	if got := ErrorCode(errors.New("x")); got != "apply_failed" {
		t.Fatalf("fallback code = %q", got)
	}
}
