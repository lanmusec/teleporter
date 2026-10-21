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

func TestSubtract(t *testing.T) {
	container := mustSubnet(t, "10.240.0.0/28")
	allocated := []*net.IPNet{mustSubnet(t, "10.240.0.4/30")}
	free := Subtract(container, allocated)
	if len(free) != 2 || free[0].String() != "10.240.0.0/30" || free[1].String() != "10.240.0.8/29" {
		t.Fatalf("free = %v, want [10.240.0.0/30 10.240.0.8/29]", free)
	}

	// 与重叠块（跨越两份分配）也能正确切分
	allocated = []*net.IPNet{mustSubnet(t, "10.240.0.2/31"), mustSubnet(t, "10.240.0.8/31")}
	free = Subtract(container, allocated)
	// 10.240.0.0/30 内 2-3 被占 → 10.240.0.0/31 空闲；4-7 空闲为 /30；8-9 被占；10-15 空闲为 /29
	want := []string{"10.240.0.0/31", "10.240.0.4/30", "10.240.0.10/31", "10.240.0.12/30"}
	if len(free) != len(want) {
		t.Fatalf("free = %v, want %v", free, want)
	}
	for i := range want {
		if free[i].String() != want[i] {
			t.Fatalf("free[%d] = %s, want %s（全部: %v）", i, free[i], want[i], free)
		}
	}

	// 全占 → 空
	if got := Subtract(mustSubnet(t, "10.0.0.0/30"), []*net.IPNet{mustSubnet(t, "10.0.0.0/29")}); len(got) != 0 {
		t.Fatalf("fully covered = %v, want empty", got)
	}
}

func TestFindBlock(t *testing.T) {
	free := []*net.IPNet{mustSubnet(t, "10.240.0.0/30"), mustSubnet(t, "10.240.0.8/29")}
	if b := FindBlock(free, 29); b == nil || b.String() != "10.240.0.8/29" {
		t.Fatalf("mask 29 = %v, want 10.240.0.8/29", b)
	}
	if b := FindBlock(free, 26); b != nil {
		t.Fatalf("mask 26 = %v, want nil", b)
	}
	// 对齐：块起点须向上取整到块边界
	if b := FindBlock([]*net.IPNet{mustSubnet(t, "10.240.0.4/30")}, 31); b == nil || b.String() != "10.240.0.4/31" {
		t.Fatalf("aligned = %v, want 10.240.0.4/31", b)
	}
	if b := FindBlock([]*net.IPNet{mustSubnet(t, "10.240.0.0/30")}, 20); b != nil {
		t.Fatalf("too big = %v, want nil", b)
	}
}

func TestContains(t *testing.T) {
	if !Contains(mustSubnet(t, "10.240.0.0/20"), mustSubnet(t, "10.240.1.0/24")) {
		t.Fatal("10.240.1.0/24 should be inside 10.240.0.0/20")
	}
	if Contains(mustSubnet(t, "10.240.0.0/24"), mustSubnet(t, "10.240.0.0/20")) {
		t.Fatal("wider net must not be contained")
	}
	if Contains(mustSubnet(t, "10.240.0.0/24"), mustSubnet(t, "10.240.1.0/24")) {
		t.Fatal("disjoint must not be contained")
	}
}

func TestFindBlocks(t *testing.T) {
	// 10.240.0.0/22 中占用 10.240.1.0/24 后，/24 空闲块应为 0、2、3。
	free := Subtract(mustSubnet(t, "10.240.0.0/22"), []*net.IPNet{mustSubnet(t, "10.240.1.0/24")})
	blocks := FindBlocks(free, 24)
	want := []string{"10.240.0.0/24", "10.240.2.0/24", "10.240.3.0/24"}
	if len(blocks) != len(want) {
		t.Fatalf("FindBlocks = %v, want %v", blocks, want)
	}
	for i, b := range blocks {
		if b.String() != want[i] {
			t.Fatalf("FindBlocks[%d] = %s, want %s", i, b, want[i])
		}
	}
	if got := FindBlocks(free, 16); got != nil {
		t.Fatalf("FindBlocks(too large) = %v, want nil", got)
	}
}
