package overlayacl

import (
	"slices"
	"testing"

	protocol "github.com/lanmusec/teleporter/proto"
)

func TestParsePorts(t *testing.T) {
	cases := []struct {
		protocol Protocol
		value    string
		want     []string
		wantErr  bool
	}{
		{ProtocolTCP, "443", []string{"443"}, false},
		{ProtocolTCP, "80, 443", []string{"80", "443"}, false},
		{ProtocolTCP, "1000-2000", []string{"1000-2000"}, false},
		{ProtocolUDP, "53", []string{"53"}, false},
		{ProtocolICMP, "", nil, false},
		{ProtocolAny, "any", nil, false},
		{ProtocolAny, "443", nil, true},
		{ProtocolICMP, "8", nil, true},
		{ProtocolTCP, "0", nil, true},
		{ProtocolTCP, "65536", nil, true},
		{ProtocolTCP, "2000-1000", nil, true},
		{ProtocolTCP, "80,", nil, true},
	}
	for _, tc := range cases {
		got, err := ParsePorts(tc.protocol, tc.value)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ParsePorts(%s, %q) error = %v, wantErr=%v", tc.protocol, tc.value, err, tc.wantErr)
		}
		if !tc.wantErr && !slices.Equal(got, tc.want) {
			t.Fatalf("ParsePorts(%s, %q) = %v, want %v", tc.protocol, tc.value, got, tc.want)
		}
	}
}

func TestValidateRule(t *testing.T) {
	valid := []*protocol.OverlayAclRule{
		{DestPrefix: "10.241.0.80/32", Protocol: "tcp", Ports: "443", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Protocol: "icmp", Action: "deny", Enabled: true},
		{DestPrefix: "10.241.0.0/24", SrcPrefix: "10.240.0.0/16", Action: "accept", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Protocol: "tcp", Action: "allow", Enabled: false},
		{DestPrefix: "10.241.0.80/32", Action: "allow", Enabled: true, NotBefore: 100, NotAfter: 200},
		{DestPrefix: "10.241.0.80/32", Action: "allow", Enabled: true, NotAfter: 200},
		{DestPrefix: "10.241.0.80/32", Action: "allow", Enabled: true, NotBefore: 100},
	}
	for i, rule := range valid {
		if err := ValidateRule(rule); err != nil {
			t.Fatalf("valid rule %d: %v", i, err)
		}
	}

	invalid := []*protocol.OverlayAclRule{
		nil,
		{DestPrefix: "", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Protocol: "sctp", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Action: "reject", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Protocol: "icmp", Ports: "8", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", SrcPrefix: "example.com", Action: "allow", Enabled: true},
		{DestPrefix: "10.241.0.80/32", Action: "allow", Enabled: true, NotBefore: -1},
		{DestPrefix: "10.241.0.80/32", Action: "allow", Enabled: true, NotAfter: -1},
		{DestPrefix: "10.241.0.80/32", Action: "allow", Enabled: true, NotBefore: 200, NotAfter: 200},
		{DestPrefix: "10.241.0.80/32", Action: "allow", Enabled: true, NotBefore: 200, NotAfter: 100},
	}
	for i, rule := range invalid {
		if err := ValidateRule(rule); err == nil {
			t.Fatalf("invalid rule %d accepted", i)
		}
	}
}
