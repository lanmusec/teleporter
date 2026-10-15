package acl

import (
	"net"
	"testing"
)

func TestRuleValidate(t *testing.T) {
	valid := []Rule{
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "any"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "80,443,8000-9000"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "icmp"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "udp", Ports: "53"},
	}
	for _, r := range valid {
		if err := r.Validate(); err != nil {
			t.Fatalf("valid rule rejected: %+v: %v", r, err)
		}
	}
	invalid := []Rule{
		{SourceVNet: "bad", DestVNet: "10.240.2.0/24", Protocol: "any"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "gre"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "icmp", Ports: "80"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "0"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "9000-8000"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "70000"},
	}
	for _, r := range invalid {
		if err := r.Validate(); err == nil {
			t.Fatalf("invalid rule accepted: %+v", r)
		}
	}
}

func TestEngineMatch(t *testing.T) {
	engine, err := New([]Rule{
		{ID: 1, SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "icmp"},
		{ID: 2, SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "8080"},
		{ID: 3, SourceVNet: "10.240.5.0/24", DestVNet: "10.240.2.0/24", Protocol: "udp", Ports: "1000-2000"},
	})
	if err != nil {
		t.Fatal(err)
	}

	src := net.ParseIP("10.240.1.10")
	dst := net.ParseIP("10.240.2.20")

	if _, ok := engine.Allow(src, dst, 1, 0); !ok { // ICMP
		t.Fatal("icmp should be allowed by rule 1")
	}
	if _, ok := engine.Allow(src, dst, 6, 8080); !ok { // TCP 8080
		t.Fatal("tcp/8080 should be allowed by rule 2")
	}
	if _, ok := engine.Allow(src, dst, 6, 80); ok {
		t.Fatal("tcp/80 must be denied (no rule)")
	}
	if _, ok := engine.Allow(src, dst, 17, 53); ok {
		t.Fatal("udp must be denied for rule 2 (tcp only)")
	}
	if _, ok := engine.Allow(net.ParseIP("10.240.3.1"), dst, 1, 0); ok {
		t.Fatal("unknown source vnet must be denied")
	}
	if _, ok := engine.Allow(net.ParseIP("10.240.5.5"), dst, 17, 1500); !ok {
		t.Fatal("udp/1500 should be allowed by rule 3 range")
	}
	if _, ok := engine.Allow(net.ParseIP("10.240.5.5"), dst, 17, 2500); ok {
		t.Fatal("udp/2500 outside range must be denied")
	}
}

func TestEngineDefaultDeny(t *testing.T) {
	engine, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := engine.Allow(net.ParseIP("10.240.1.1"), net.ParseIP("10.240.2.1"), 1, 0); ok {
		t.Fatal("empty engine must deny")
	}
	var nilEngine *Engine
	if _, ok := nilEngine.Allow(net.ParseIP("10.240.1.1"), net.ParseIP("10.240.2.1"), 1, 0); ok {
		t.Fatal("nil engine must deny")
	}
}
