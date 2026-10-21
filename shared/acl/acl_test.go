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

func TestWildcardRules(t *testing.T) {
	valid := []Rule{
		{SourceVNet: "*", DestVNet: "*", Protocol: "any"},
		{SourceVNet: "*", DestVNet: "10.240.2.0/24", Protocol: "icmp"},
		{SourceVNet: "10.240.1.0/24", DestVNet: "*", Protocol: "tcp", Ports: "443"},
	}
	for _, r := range valid {
		if err := r.Validate(); err != nil {
			t.Fatalf("valid wildcard rule rejected: %+v: %v", r, err)
		}
	}

	engine, err := New([]Rule{
		{ID: 1, SourceVNet: "*", DestVNet: "10.240.2.0/24", Protocol: "icmp"},
		{ID: 2, SourceVNet: "10.240.1.0/24", DestVNet: "*", Protocol: "tcp", Ports: "443"},
		{ID: 3, SourceVNet: "*", DestVNet: "*", Protocol: "udp", Ports: "53"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		src, dst string
		proto    uint8
		port     uint16
		wantID   uint64
		wantOK   bool
	}{
		{"10.240.9.1", "10.240.2.5", 1, 0, 1, true},   // 任意源 -> 段B icmp
		{"10.240.1.5", "10.240.9.5", 6, 443, 2, true}, // 段A -> 任意 tcp/443
		{"10.240.1.5", "10.240.9.5", 6, 80, 0, false}, // 端口不匹配
		{"10.240.9.1", "10.240.8.1", 17, 53, 3, true}, // 全网信任 udp/53
		{"10.240.9.1", "10.240.8.1", 6, 53, 0, false}, // 协议不匹配
	}
	for _, c := range cases {
		id, ok := engine.Allow(net.ParseIP(c.src), net.ParseIP(c.dst), c.proto, c.port)
		if ok != c.wantOK || (ok && id != c.wantID) {
			t.Fatalf("Allow(%s->%s proto=%d port=%d) = %d,%v want %d,%v",
				c.src, c.dst, c.proto, c.port, id, ok, c.wantID, c.wantOK)
		}
	}

	// 全网互信单规则
	mesh, err := New([]Rule{{ID: 9, SourceVNet: "*", DestVNet: "*", Protocol: "any"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mesh.Allow(net.ParseIP("10.240.1.1"), net.ParseIP("10.240.2.1"), 6, 1); !ok {
		t.Fatal("* -> * any 应放行任意跨网流量")
	}
}

func TestRuleReversed(t *testing.T) {
	r := Rule{SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "80"}
	rev := r.Reversed()
	if rev.SourceVNet != r.DestVNet || rev.DestVNet != r.SourceVNet || rev.Protocol != r.Protocol || rev.Ports != r.Ports || rev.ID != 0 {
		t.Fatalf("Reversed = %+v", rev)
	}
}
