package proxyacl

import (
	"net"
	"testing"
)

func TestRuleValidate(t *testing.T) {
	valid := []Rule{
		{DestCIDR: "192.168.1.0/24", Protocol: ProtocolTCP, Ports: "443"},
		{DestCIDR: "10.0.0.0/8", Protocol: ProtocolUDP},
		{DestCIDR: "0.0.0.0/0", Protocol: ProtocolTCP, Ports: "80,443,8000-9000"},
		{DestCIDR: "2001:db8::/32", Protocol: ProtocolTCP, Ports: "1-65535"},
	}
	for _, r := range valid {
		if err := r.Validate(); err != nil {
			t.Errorf("valid rule %+v: %v", r, err)
		}
	}
	invalid := []Rule{
		{DestCIDR: "", Protocol: ProtocolTCP},
		{DestCIDR: "192.168.1.1", Protocol: ProtocolTCP},
		{DestCIDR: "192.168.1.0/24", Protocol: "any"},
		{DestCIDR: "192.168.1.0/24", Protocol: "icmp"},
		{DestCIDR: "192.168.1.0/24", Protocol: ProtocolTCP, Ports: "0"},
		{DestCIDR: "192.168.1.0/24", Protocol: ProtocolTCP, Ports: "9000-8000"},
		{DestCIDR: "192.168.1.0/24", Protocol: ProtocolTCP, Ports: "abc"},
	}
	for _, r := range invalid {
		if err := r.Validate(); err == nil {
			t.Errorf("invalid rule accepted: %+v", r)
		}
	}
}

func TestEngineAllow(t *testing.T) {
	e, err := New([]Rule{
		{ID: 1, DestCIDR: "192.168.1.0/24", Protocol: ProtocolTCP, Ports: "443", Enabled: true},
		{ID: 2, DestCIDR: "10.0.0.0/8", Protocol: ProtocolUDP, Enabled: true},
		{ID: 3, DestCIDR: "172.16.0.0/12", Protocol: ProtocolTCP, Ports: "1-1024", Enabled: false},
	})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	if e.RuleCount() != 2 {
		t.Fatalf("rule count = %d, want 2 (disabled skipped)", e.RuleCount())
	}

	cases := []struct {
		dest  string
		proto string
		port  uint16
		want  uint64
		ok    bool
	}{
		{"192.168.1.10", ProtocolTCP, 443, 1, true},
		{"192.168.1.10", ProtocolTCP, 80, 0, false},
		{"192.168.1.10", ProtocolUDP, 443, 0, false},
		{"10.2.3.4", ProtocolUDP, 5353, 2, true},
		{"10.2.3.4", ProtocolTCP, 5353, 0, false},
		{"172.16.1.1", ProtocolTCP, 22, 0, false}, // disabled
		{"8.8.8.8", ProtocolTCP, 443, 0, false},
	}
	for _, tc := range cases {
		id, ok := e.Allow(net.ParseIP(tc.dest), tc.proto, tc.port)
		if id != tc.want || ok != tc.ok {
			t.Errorf("Allow(%s, %s, %d) = %d,%v; want %d,%v", tc.dest, tc.proto, tc.port, id, ok, tc.want, tc.ok)
		}
	}

	var nilEngine *Engine
	if _, ok := nilEngine.Allow(net.ParseIP("1.1.1.1"), ProtocolTCP, 80); ok {
		t.Fatal("nil engine must deny")
	}
}

func TestEngineRejectsInvalidRule(t *testing.T) {
	if _, err := New([]Rule{{ID: 7, DestCIDR: "bad", Protocol: ProtocolTCP, Enabled: true}}); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestDangerous(t *testing.T) {
	dangerous := []string{
		"0.0.0.0", "127.0.0.1", "127.8.9.10", "169.254.1.1",
		"224.0.0.1", "239.255.255.250", "255.255.255.255", "240.0.0.1",
		"::1", "::", "fe80::1", "ff02::1",
	}
	for _, s := range dangerous {
		if !IsDangerous(net.ParseIP(s)) {
			t.Errorf("%s should be dangerous", s)
		}
	}
	safe := []string{"192.168.1.1", "10.0.0.1", "172.16.0.1", "8.8.8.8", "2001:db8::1"}
	for _, s := range safe {
		if IsDangerous(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	if !IsDangerous(nil) {
		t.Error("nil should be dangerous")
	}
}
