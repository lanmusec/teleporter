package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/njarr/overlink/internal/protocol"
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
	resp := &protocol.RegisterResp{
		Vnets: []*protocol.VnetAssignment{
			{RealSubnet: "192.168.1.0/24", VnetCidr: "10.240.1.0/24", GatewayVip: "10.240.1.1"},
		},
		Routes: []*protocol.Route{
			{VnetCidr: "10.240.1.0/24", Subnet: "192.168.1.0/24", PeerId: []byte(self)},
			{VnetCidr: "10.240.2.0/24", Subnet: "192.168.2.0/24", PeerId: []byte(peerB)},
		},
	}
	rt, err := buildRouteTable(self, resp)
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
