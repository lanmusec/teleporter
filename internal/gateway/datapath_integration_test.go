package gateway

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/njarr/overlink/internal/p2p"
	"github.com/njarr/overlink/internal/regclient"
	"github.com/njarr/overlink/internal/registry/server"
	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/vnet"
)

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(msg)
}

type gwEnv struct {
	node   *p2p.Node
	client *regclient.Client
	table  *routeTable
	dp     *Datapath
	fio    *fakeIO
	tm     *tunnelManager
}

func newGWEnv(t *testing.T, ctx context.Context, keyName, regAddr, subnet string) *gwEnv {
	t.Helper()
	node, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), keyName+".key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })

	client, err := regclient.New(node.Host, []string{regAddr}, time.Second, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(ctx, regclient.Params{ReachableSubnets: []string{subnet}}); err != nil {
		t.Fatal(err)
	}
	table, err := buildRouteTable(node.Host.ID(), client.State())
	if err != nil {
		t.Fatal(err)
	}

	fio := &fakeIO{}
	tm := newTunnelManager(node.Host, client, testLog())
	dp := newDatapath(testLog(), fio, table, tm, 1310)
	tm.setRx(dp.handleFromTunnel)
	node.Host.SetStreamHandler(tunnelProtocolID, tm.handleInboundStream)

	return &gwEnv{node: node, client: client, table: table, dp: dp, fio: fio, tm: tm}
}

// refresh 重新注册以拉取最新路由（MVP 无按需增量，重注册即全量）。
func (g *gwEnv) refresh(t *testing.T, ctx context.Context, subnet string) {
	t.Helper()
	if _, err := g.client.Register(ctx, regclient.Params{ReachableSubnets: []string{subnet}}); err != nil {
		t.Fatal(err)
	}
	table, err := buildRouteTable(g.node.Host.ID(), g.client.State())
	if err != nil {
		t.Fatal(err)
	}
	g.table = table
	g.dp.setTable(table)
}

func TestDatapathEndToEndOverLibp2p(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	regNode, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "olreg.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { regNode.Close() })

	pool, err := vnet.ParsePool("10.240.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Options{
		Host: regNode.Host, Store: store.NewMem(), Pool: pool,
		TTL: time.Minute, Log: testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	go srv.Run(ctx)
	regAddr := fmt.Sprintf("%s/p2p/%s", regNode.Host.Addrs()[0], regNode.Host.ID())

	gwA := newGWEnv(t, ctx, "gw-a", regAddr, "192.168.1.0/24")
	gwB := newGWEnv(t, ctx, "gw-b", regAddr, "192.168.2.0/24")
	// 双方各再注册一次，确保路由表都包含对方
	gwA.refresh(t, ctx, "192.168.1.0/24")
	gwB.refresh(t, ctx, "192.168.2.0/24")

	// 预建立隧道（含对端 datagram 接收循环），与 runDatapath 的行为一致
	gwA.tm.Ensure(ctx, gwB.node.Host.ID())
	gwB.tm.Ensure(ctx, gwA.node.Host.ID())

	// 实际分配的虚拟段（首个空闲段，非固定值）
	vnetA := gwA.table.own[0].vnet
	vnetB := gwB.table.own[0].vnet
	realA, realB := gwA.table.own[0].real, gwB.table.own[0].real

	// A 网设备 192.168.1.10 → B 网 192.168.2.50（虚拟地址由同掩码映射得出）
	hostA := net.ParseIP("192.168.1.10")
	hostB := net.ParseIP("192.168.2.50")
	virtA := vnet.Translate(hostA, realA, vnetA)
	virtB := vnet.Translate(hostB, realB, vnetB)

	pkt := buildIPv4UDP(t, hostA, virtB, 40000, 53, []byte("ping-b"))
	gwA.dp.handleFromLAN(ctx, pkt)
	t.Logf("A stats: rxLAN=%d txTunnel=%d dropLAN=%d dropSend=%d",
		gwA.dp.stats.rxFromLAN.Load(), gwA.dp.stats.txToTunnel.Load(),
		gwA.dp.stats.dropLAN.Load(), gwA.dp.stats.dropSend.Load())

	waitUntil(t, 10*time.Second, func() bool { return gwB.fio.lastWrite() != nil }, "B 未收到隧道包")
	got := gwB.fio.lastWrite()
	h, err := parseIPv4(got)
	if err != nil {
		t.Fatal(err)
	}
	if net.IP(h.src[:]).String() != virtA.String() || net.IP(h.dst[:]).String() != hostB.String() {
		t.Fatalf("B 侧翻译结果 = %s -> %s（期望 %s -> %s）", h.src, h.dst, virtA, hostB)
	}
	verifyChecksums(t, got)

	// 反向：B 网设备 → A 网设备
	pkt2 := buildIPv4UDP(t, hostB, virtA, 53, 40000, []byte("pong-a"))
	gwB.dp.handleFromLAN(ctx, pkt2)

	waitUntil(t, 10*time.Second, func() bool { return gwA.fio.lastWrite() != nil }, "A 未收到反向隧道包")
	got2 := gwA.fio.lastWrite()
	h2, err := parseIPv4(got2)
	if err != nil {
		t.Fatal(err)
	}
	if net.IP(h2.src[:]).String() != virtB.String() || net.IP(h2.dst[:]).String() != hostA.String() {
		t.Fatalf("A 侧反向翻译 = %s -> %s（期望 %s -> %s）", h2.src, h2.dst, virtB, hostA)
	}
	verifyChecksums(t, got2)

	// 伪源丢弃：冒充不属于该对端网段的源
	dropsBefore := gwB.dp.stats.dropTunnel.Load()
	spoof := buildIPv4UDP(t, net.ParseIP("10.240.9.9"), virtA, 1, 2, []byte("s"))
	gwB.dp.handleFromTunnel(gwA.node.Host.ID(), spoof)
	if gwB.dp.stats.dropTunnel.Load() != dropsBefore+1 {
		t.Fatal("spoofed src should be dropped")
	}

	// A 的路由把 B 的虚拟段指向 gwB
	if pid, ok := gwA.table.matchPeer(virtB); !ok || pid != gwB.node.Host.ID() {
		t.Fatalf("route mismatch: %s %v", pid, ok)
	}
}
