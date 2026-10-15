package vnet

import (
	"net"
	"testing"
)

func mustPool(t *testing.T, cidr string) *Pool {
	t.Helper()
	p, err := ParsePool(cidr)
	if err != nil {
		t.Fatalf("pool %s: %v", cidr, err)
	}
	return p
}

func mustSubnet(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	n, err := ParseSubnet(cidr)
	if err != nil {
		t.Fatalf("subnet %s: %v", cidr, err)
	}
	return n
}

func TestParseErrors(t *testing.T) {
	if _, err := ParsePool("not-a-cidr"); err == nil {
		t.Fatal("expected error for invalid pool")
	}
	if _, err := ParsePool("fd00::/8"); err == nil {
		t.Fatal("expected error for IPv6 pool")
	}
	if _, err := ParseSubnet("192.168.1.0"); err == nil {
		t.Fatal("expected error for non-CIDR subnet")
	}
}

func TestAllocateSequential(t *testing.T) {
	p := mustPool(t, "10.240.0.0/12")

	v1, err := p.Allocate(mustSubnet(t, "192.168.1.0/24"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := v1.String(); got != "10.240.0.0/24" {
		t.Fatalf("v1 = %s, want 10.240.0.0/24", got)
	}

	v2, err := p.Allocate(mustSubnet(t, "192.168.2.0/24"), []*net.IPNet{v1})
	if err != nil {
		t.Fatal(err)
	}
	if got := v2.String(); got != "10.240.1.0/24" {
		t.Fatalf("v2 = %s, want 10.240.1.0/24", got)
	}
}

func TestAllocateDuplicateRealSubnets(t *testing.T) {
	p := mustPool(t, "10.240.0.0/12")
	real := mustSubnet(t, "192.168.1.0/24")

	v1, err := p.Allocate(real, nil)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := p.Allocate(real, []*net.IPNet{v1})
	if err != nil {
		t.Fatalf("duplicate real subnet across networks must be allowed: %v", err)
	}
	if Overlaps(v1, v2) {
		t.Fatalf("v1 %s and v2 %s overlap", v1, v2)
	}
}

func TestAllocateRejections(t *testing.T) {
	p := mustPool(t, "10.240.0.0/12")

	if _, err := p.Allocate(mustSubnet(t, "10.0.0.0/8"), nil); err == nil {
		t.Fatal("expected error: /8 doesn't fit /12 pool")
	}
	if _, err := p.Allocate(mustSubnet(t, "192.168.1.0/31"), nil); err == nil {
		t.Fatal("expected error: /31 out of supported range")
	}
	if _, err := p.Allocate(mustSubnet(t, "10.240.5.0/24"), nil); err == nil {
		t.Fatal("expected error: subnet overlaps pool")
	}

	big, err := p.Allocate(mustSubnet(t, "172.16.0.0/16"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := big.String(); got != "10.240.0.0/16" {
		t.Fatalf("big = %s, want 10.240.0.0/16", got)
	}
}

func TestAllocateExhaustion(t *testing.T) {
	p := mustPool(t, "10.240.0.0/30")

	v1, err := p.Allocate(mustSubnet(t, "192.168.0.0/30"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Allocate(mustSubnet(t, "192.168.1.0/30"), []*net.IPNet{v1}); err == nil {
		t.Fatal("expected pool exhaustion error")
	}
}

func TestGatewayVIP(t *testing.T) {
	v := mustSubnet(t, "10.240.2.0/24")
	if got := GatewayVIP(v).String(); got != "10.240.2.1" {
		t.Fatalf("gateway vip = %s, want 10.240.2.1", got)
	}
}

func TestTranslate(t *testing.T) {
	real := mustSubnet(t, "192.168.1.0/24")
	virtual := mustSubnet(t, "10.240.2.0/24")

	got := Translate(net.ParseIP("192.168.1.50"), real, virtual)
	if got.String() != "10.240.2.50" {
		t.Fatalf("translate = %s, want 10.240.2.50", got)
	}

	back := Translate(got, virtual, real)
	if back.String() != "192.168.1.50" {
		t.Fatalf("reverse translate = %s, want 192.168.1.50", back)
	}

	got = Translate(net.ParseIP("192.168.1.0"), real, virtual)
	if got.String() != "10.240.2.0" {
		t.Fatalf("network address translate = %s, want 10.240.2.0", got)
	}
}
