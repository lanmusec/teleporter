package overlayacl

import (
	"slices"
	"testing"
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
