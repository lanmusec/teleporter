package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/internal/acl"
	"github.com/lanmusec/teleporter/internal/protocol"
	"github.com/lanmusec/teleporter/internal/regclient"
)

type fakeIO struct {
	mu     sync.Mutex
	writes [][]byte
}

func (f *fakeIO) Read([]byte) (int, error) {
	select {} // 测试中不驱动 Run 循环时阻塞
}

func (f *fakeIO) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (f *fakeIO) lastWrite() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.writes) == 0 {
		return nil
	}
	return f.writes[len(f.writes)-1]
}

func (f *fakeIO) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = nil
}

type fakeSender struct {
	mu   sync.Mutex
	pkts map[peer.ID][][]byte
	err  error
}

func (f *fakeSender) Send(_ context.Context, to peer.ID, pkt []byte) error {
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pkts == nil {
		f.pkts = make(map[peer.ID][][]byte)
	}
	f.pkts[to] = append(f.pkts[to], append([]byte(nil), pkt...))
	return nil
}

func (f *fakeSender) last(to peer.ID) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	pkts := f.pkts[to]
	if len(pkts) == 0 {
		return nil
	}
	return pkts[len(pkts)-1]
}

func testTable(t *testing.T, self, peerB peer.ID) *routeTable {
	t.Helper()
	st := &regclient.State{
		Vnets: []*protocol.VnetAssignment{
			{RealSubnet: "192.168.1.0/24", VnetCidr: "10.240.1.0/24", GatewayVip: "10.240.1.1"},
		},
		Routes: []*protocol.Route{
			{VnetCidr: "10.240.1.0/24", Subnet: "192.168.1.0/24", PeerId: []byte(self)},
			{VnetCidr: "10.240.2.0/24", Subnet: "192.168.2.0/24", PeerId: []byte(peerB)},
		},
	}
	rt, err := buildRouteTable(self, st)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func TestRouteTable(t *testing.T) {
	self := peer.ID("self")
	peerB := peer.ID("peerB")
	rt := testTable(t, self, peerB)

	if got, ok := rt.matchPeer(net.ParseIP("10.240.2.50")); !ok || got != peerB {
		t.Fatalf("matchPeer = %s, %v", got, ok)
	}
	if _, ok := rt.matchPeer(net.ParseIP("10.240.9.1")); ok {
		t.Fatal("unexpected match for unknown vnet")
	}
	if got, ok := rt.toVnet(net.ParseIP("192.168.1.10")); !ok || got.String() != "10.240.1.10" {
		t.Fatalf("toVnet = %v %v", got, ok)
	}
	if got, ok := rt.toReal(net.ParseIP("10.240.1.10")); !ok || got.String() != "192.168.1.10" {
		t.Fatalf("toReal = %v %v", got, ok)
	}
	if !rt.srcBelongsToPeer(peerB, net.ParseIP("10.240.2.50")) {
		t.Fatal("srcBelongsToPeer should accept peer vnet src")
	}
	if rt.srcBelongsToPeer(peerB, net.ParseIP("10.240.1.10")) {
		t.Fatal("srcBelongsToPeer should reject own-vnet src")
	}
}

func newTestDatapath(t *testing.T, sender tunnelSender) (*Datapath, *fakeIO) {
	t.Helper()
	fio := &fakeIO{}
	self := peer.ID("self")
	rt := testTable(t, self, peer.ID("peerB"))
	return newDatapath(testLog(), fio, rt, sender, 1310), fio
}

func TestDatapathLANToTunnel(t *testing.T) {
	peerB := peer.ID("peerB")
	sender := &fakeSender{}
	d, _ := newTestDatapath(t, sender)

	pkt := buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 40000, 53, []byte("dns"))
	d.handleFromLAN(context.Background(), pkt)

	sent := sender.last(peerB)
	if sent == nil {
		t.Fatal("no packet sent to peer B")
	}
	h, err := parseIPv4(sent)
	if err != nil {
		t.Fatal(err)
	}
	if net.IP(h.src[:]).String() != "10.240.1.10" || net.IP(h.dst[:]).String() != "10.240.2.50" {
		t.Fatalf("translated to %s -> %s", h.src, h.dst)
	}
	verifyChecksums(t, sent)
	if d.stats.txToTunnel.Load() != 1 {
		t.Fatalf("txToTunnel = %d", d.stats.txToTunnel.Load())
	}
}

func TestDatapathLANDropUnknownDst(t *testing.T) {
	sender := &fakeSender{}
	d, _ := newTestDatapath(t, sender)

	pkt := buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("8.8.8.8"), 1, 53, []byte("x"))
	d.handleFromLAN(context.Background(), pkt)
	if len(sender.pkts) != 0 {
		t.Fatal("packet to non-vnet dst must be dropped")
	}
	if d.stats.dropLAN.Load() != 1 {
		t.Fatalf("dropLAN = %d", d.stats.dropLAN.Load())
	}
}

func TestDatapathTunnelToLAN(t *testing.T) {
	peerB := peer.ID("peerB")
	sender := &fakeSender{}
	d, fio := newTestDatapath(t, sender)

	pkt := buildIPv4UDP(t, net.ParseIP("10.240.2.50"), net.ParseIP("10.240.1.10"), 53, 40000, []byte("reply"))
	d.handleFromTunnel(peerB, pkt)

	out := fio.lastWrite()
	if out == nil {
		t.Fatal("no packet written to tun")
	}
	h, _ := parseIPv4(out)
	if net.IP(h.src[:]).String() != "10.240.2.50" || net.IP(h.dst[:]).String() != "192.168.1.10" {
		t.Fatalf("translated to %s -> %s", h.src, h.dst)
	}
	verifyChecksums(t, out)
}

func TestDatapathTunnelRejectsSpoofedSrc(t *testing.T) {
	peerB := peer.ID("peerB")
	d, fio := newTestDatapath(t, &fakeSender{})

	pkt := buildIPv4UDP(t, net.ParseIP("10.240.9.9"), net.ParseIP("10.240.1.10"), 53, 40000, []byte("spoof"))
	d.handleFromTunnel(peerB, pkt)
	if fio.lastWrite() != nil {
		t.Fatal("spoofed source must be dropped")
	}
	if d.stats.dropTunnel.Load() != 1 {
		t.Fatalf("dropTunnel = %d", d.stats.dropTunnel.Load())
	}
}

func TestDatapathClampsMSS(t *testing.T) {
	sender := &fakeSender{}
	d, _ := newTestDatapath(t, sender)

	mssOpt := []byte{2, 4, 0x05, 0xb4} // 1460
	pkt := buildIPv4TCP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 0x02, mssOpt, nil)
	d.handleFromLAN(context.Background(), pkt)

	sent := sender.last(peer.ID("peerB"))
	if sent == nil {
		t.Fatal("no SYN forwarded")
	}
	h, _ := parseIPv4(sent)
	tcp := sent[h.ihl:]
	if len(tcp) < 24 {
		t.Fatal("short tcp")
	}
	if mss := binary.BigEndian.Uint16(tcp[22:24]); mss != 1310 {
		t.Fatalf("mss = %d, want 1310", mss)
	}
	verifyChecksums(t, sent)
}

func TestDatapathSendErrorCounted(t *testing.T) {
	d, _ := newTestDatapath(t, &fakeSender{err: errors.New("boom")})
	pkt := buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 1, 2, []byte("x"))
	d.handleFromLAN(context.Background(), pkt)
	if d.stats.dropSend.Load() != 1 {
		t.Fatalf("dropSend = %d", d.stats.dropSend.Load())
	}
}

// mkTCPWithPorts 构造 TCP 包并覆盖源/目的端口（校验和在数据面改写时重算）。
func mkTCPWithPorts(t *testing.T, src, dst net.IP, sport, dport uint16, flags uint8) []byte {
	t.Helper()
	pkt := buildIPv4TCP(t, src, dst, flags, nil, []byte("x"))
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	return pkt
}

func TestDatapathACLEnforcement(t *testing.T) {
	peerB := peer.ID("peerB")
	sender := &fakeSender{}
	d, fio := newTestDatapath(t, sender)

	eng, err := acl.New([]acl.Rule{{
		ID: 7, SourceVNet: "10.240.1.0/24", DestVNet: "10.240.2.0/24", Protocol: "tcp", Ports: "8080",
	}})
	if err != nil {
		t.Fatal(err)
	}
	d.setACL(eng)

	// 允许：A 侧 tcp/8080 命中规则
	d.handleFromLAN(context.Background(), mkTCPWithPorts(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 40000, 8080, 0x02))
	if sender.last(peerB) == nil {
		t.Fatal("tcp/8080 should be allowed")
	}

	// 拒绝：A 侧 tcp/80 无规则
	before := len(sender.pkts[peerB])
	d.handleFromLAN(context.Background(), mkTCPWithPorts(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 40001, 80, 0x02))
	if len(sender.pkts[peerB]) != before {
		t.Fatal("tcp/80 must be denied")
	}
	if d.stats.dropACL.Load() != 1 {
		t.Fatalf("dropACL = %d, want 1", d.stats.dropACL.Load())
	}

	// 回程 established：B->A 的 tcp 8080→40000（反向已有放行流）应放行，无需反向规则
	ret := mkTCPWithPorts(t, net.ParseIP("10.240.2.50"), net.ParseIP("10.240.1.10"), 8080, 40000, 0x10)
	d.handleFromTunnel(peerB, ret)
	if fio.lastWrite() == nil {
		t.Fatal("established return flow should be allowed")
	}

	// 未建连的其它端口回程仍然拒绝
	ret2 := mkTCPWithPorts(t, net.ParseIP("10.240.2.50"), net.ParseIP("10.240.1.10"), 80, 40002, 0x10)
	d.handleFromTunnel(peerB, ret2)
	if got := d.stats.dropACL.Load(); got != 2 {
		t.Fatalf("dropACL = %d, want 2", got)
	}
}

func TestDatapathNilACLEngineAllows(t *testing.T) {
	sender := &fakeSender{}
	d, _ := newTestDatapath(t, sender)
	// 未设置引擎（测试/调试语义）：不启用强制
	pkt := buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.2.50"), 40000, 53, []byte("x"))
	d.handleFromLAN(context.Background(), pkt)
	if sender.last(peer.ID("peerB")) == nil {
		t.Fatal("nil engine must not enforce")
	}
}
