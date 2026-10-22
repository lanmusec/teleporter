package gateway

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/center/registrytest"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
	"github.com/lanmusec/teleporter/shared/vnet"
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

func newGWEnv(t *testing.T, ctx context.Context, st registrytest.Store, keyName, regAddr, subnet string) *gwEnv {
	return newGWEnvInNetwork(t, ctx, st, keyName, regAddr, "main", subnet)
}

// testOwnerID 是测试网络 owner（系统管理员）的用户 ID。
var testOwnerID uint64

// seedTestAdmin 创建测试管理员用户，返回用户 ID。
func seedTestAdmin(t *testing.T, st registrytest.Store) uint64 {
	t.Helper()
	ctx := context.Background()
	uid, err := st.CreateUser(ctx, registrytest.User{
		Username:     fmt.Sprintf("gw-test-admin-%d", time.Now().UnixNano()),
		PasswordHash: "x",
		Role:         "admin",
	})
	if err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	testOwnerID = uid
	return uid
}

func testVnetSpace(t *testing.T) *vnet.Pool {
	t.Helper()
	p, err := vnet.ParsePool("10.240.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// mintTestToken 确保网络存在并签发一个多次使用的测试 token
// （直接写 store，绕过管理 API）。
func mintTestToken(t *testing.T, st registrytest.Store, network string) string {
	t.Helper()
	tctx := context.Background()
	net, err := st.GetNetworkByID(tctx, network)
	if errors.Is(err, registrytest.ErrNotFound) {
		if err := st.CreateNetwork(tctx, registrytest.Network{ID: network, OwnerUserID: testOwnerID}); err != nil {
			t.Fatal(err)
		}
		net, err = st.GetNetworkByID(tctx, network)
	}
	if err != nil {
		t.Fatal(err)
	}
	plain := fmt.Sprintf("tp-enr-%s-%d", network, time.Now().UnixNano())
	sum := sha256.Sum256([]byte(plain))
	if err := st.CreateToken(tctx, registrytest.Token{
		ID: plain, NetworkUID: net.UID, ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 100, CreatedAt: time.Now(),
	}, sum[:]); err != nil {
		t.Fatal(err)
	}
	return plain
}

func newGWEnvInNetwork(t *testing.T, ctx context.Context, st registrytest.Store, keyName, regAddr, network, subnet string) *gwEnv {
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
	if _, err := client.Register(ctx, regclient.Params{EnrollToken: mintTestToken(t, st, network), ReachableSubnets: []string{subnet}}); err != nil {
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
	p := regclient.Params{ReachableSubnets: []string{subnet}}
	if _, err := g.client.Register(ctx, p); err != nil {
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
		IdentityKeyPath: filepath.Join(t.TempDir(), "tcenter.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { regNode.Close() })

	st := registrytest.NewMemStore()
	seedTestAdmin(t, st)
	srv, err := registrytest.NewServer(registrytest.Options{
		Host: regNode.Host, Store: st,
		TTL: time.Minute, VnetSpace: testVnetSpace(t), Log: testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	go srv.Run(ctx)
	regAddr := fmt.Sprintf("%s/p2p/%s", regNode.Host.Addrs()[0], regNode.Host.ID())

	gwA := newGWEnv(t, ctx, st, "gw-a", regAddr, "192.168.1.0/24")
	gwB := newGWEnv(t, ctx, st, "gw-b", regAddr, "192.168.2.0/24")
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

// TestThreeGatewayMesh 验证 >2 个网关的全互联：三张网两两互通
// （C 最后加入，A/B 的路由表经重注册/Sync 自动补齐），并保持跨对端反伪源。
func TestThreeGatewayMesh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	regNode, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "tcenter.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { regNode.Close() })

	st := registrytest.NewMemStore()
	seedTestAdmin(t, st)
	srv, err := registrytest.NewServer(registrytest.Options{
		Host: regNode.Host, Store: st,
		TTL: time.Minute, VnetSpace: testVnetSpace(t), Log: testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	go srv.Run(ctx)
	regAddr := fmt.Sprintf("%s/p2p/%s", regNode.Host.Addrs()[0], regNode.Host.ID())

	gwA := newGWEnv(t, ctx, st, "mesh-a", regAddr, "192.168.1.0/24")
	gwB := newGWEnv(t, ctx, st, "mesh-b", regAddr, "192.168.2.0/24")
	gwC := newGWEnv(t, ctx, st, "mesh-c", regAddr, "192.168.3.0/24")
	// 重注册拉齐路由（生产环境由 Sync 巡检自动完成）
	gwA.refresh(t, ctx, "192.168.1.0/24")
	gwB.refresh(t, ctx, "192.168.2.0/24")
	gwC.refresh(t, ctx, "192.168.3.0/24")

	gws := []*gwEnv{gwA, gwB, gwC}
	for _, x := range gws {
		for _, y := range gws {
			if x != y {
				x.tm.Ensure(ctx, y.node.Host.ID())
			}
		}
	}

	type ep struct{ real, virt net.IP }
	epOf := func(gw *gwEnv) ep {
		// 真实网段 192.168.<x>.0/24：第三段取自网段地址
		real := net.ParseIP(fmt.Sprintf("192.168.%d.50", gw.table.own[0].real.IP.To4()[2]))
		return ep{real: real, virt: vnet.Translate(real, gw.table.own[0].real, gw.table.own[0].vnet)}
	}
	a, b, c := epOf(gwA), epOf(gwB), epOf(gwC)

	// 前置断言：路由与源翻译就绪（曾在高负载下出现一次未复现的丢包，
	// 丢包点已加 Debug 日志；此处断言便于定位）
	if pid, ok := gwA.table.matchPeer(b.virt); !ok {
		t.Fatalf("matchPeer(%s) 失败；A peers=%v", b.virt, gwA.table.peerRoutes())
	} else if pid != gwB.node.Host.ID() {
		t.Fatalf("matchPeer(%s) 指向 %s，期望 %s", b.virt, pid, gwB.node.Host.ID())
	}
	if _, ok := gwA.table.toVnet(a.real); !ok {
		t.Fatalf("toVnet(%s) 失败；A own=%v", a.real, gwA.table.own)
	}

	check := func(name string, from, sink *gwEnv, src, dst ep) {
		t.Helper()
		sink.fio.reset()
		from.dp.handleFromLAN(ctx, buildIPv4UDP(t, src.real, dst.virt, 40000, 53, []byte(name)))
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) && sink.fio.lastWrite() == nil {
			time.Sleep(20 * time.Millisecond)
		}
		if sink.fio.lastWrite() == nil {
			t.Fatalf("%s 未送达: from(rx_lan=%d tx_tun=%d dropLAN=%d dropSend=%d) sink(rx_tun=%d dropTun=%d dropACL=%d)",
				name, from.dp.stats.rxFromLAN.Load(), from.dp.stats.txToTunnel.Load(),
				from.dp.stats.dropLAN.Load(), from.dp.stats.dropSend.Load(),
				sink.dp.stats.rxFromTunnel.Load(), sink.dp.stats.dropTunnel.Load(), sink.dp.stats.dropACL.Load())
		}
		h, err := parseIPv4(sink.fio.lastWrite())
		if err != nil {
			t.Fatal(err)
		}
		if net.IP(h.src[:]).String() != src.virt.String() || net.IP(h.dst[:]).String() != dst.real.String() {
			t.Fatalf("%s 翻译 = %s -> %s，期望 %s -> %s", name, h.src, h.dst, src.virt, dst.real)
		}
		verifyChecksums(t, sink.fio.lastWrite())
	}

	check("A→B", gwA, gwB, a, b)
	check("A→C", gwA, gwC, a, c)
	check("B→A", gwB, gwA, b, a)
	check("B→C", gwB, gwC, b, c)
	check("C→A", gwC, gwA, c, a)
	check("C→B", gwC, gwB, c, b)

	// 路由均指向正确的对端
	if pid, ok := gwA.table.matchPeer(c.virt); !ok || pid != gwC.node.Host.ID() {
		t.Fatalf("A 路由未指向 C: %s %v", pid, ok)
	}
	if pid, ok := gwC.table.matchPeer(b.virt); !ok || pid != gwB.node.Host.ID() {
		t.Fatalf("C 路由未指向 B: %s %v", pid, ok)
	}

	// 跨对端反伪源：B 的隧道上伪造 C 网段源地址必须被丢弃
	spoof := buildIPv4UDP(t, c.virt, a.virt, 53, 40000, []byte("spoof"))
	dropsBefore := gwA.dp.stats.dropTunnel.Load()
	gwA.dp.handleFromTunnel(gwB.node.Host.ID(), spoof)
	if gwA.dp.stats.dropTunnel.Load() != dropsBefore+1 {
		t.Fatal("跨对端伪源未被丢弃")
	}
}

// TestNetworkIsolationDataplane 验证组网隔离的纵深防御：
// 跨组网对端不在本网路由表内；即使 out-of-band 建连并把隧道包注入进来，
// 也会因源地址不属于"本网对端"而被数据面丢弃。
func TestNetworkIsolationDataplane(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	regNode, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "tcenter.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { regNode.Close() })

	st := registrytest.NewMemStore()
	seedTestAdmin(t, st)
	if err := st.CreateNetwork(ctx, registrytest.Network{ID: "net-b", OwnerUserID: testOwnerID}); err != nil {
		t.Fatal(err)
	}
	srv, err := registrytest.NewServer(registrytest.Options{
		Host: regNode.Host, Store: st,
		TTL: time.Minute, VnetSpace: testVnetSpace(t), Log: testLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	go srv.Run(ctx)
	regAddr := fmt.Sprintf("%s/p2p/%s", regNode.Host.Addrs()[0], regNode.Host.ID())

	gwA1 := newGWEnvInNetwork(t, ctx, st, "iso-a1", regAddr, "main", "192.168.1.0/24")
	gwA2 := newGWEnvInNetwork(t, ctx, st, "iso-a2", regAddr, "main", "192.168.2.0/24")
	gwB := newGWEnvInNetwork(t, ctx, st, "iso-b", regAddr, "net-b", "192.168.1.0/24") // 与 A1 同真实网段（跨网合法）
	gwA1.refresh(t, ctx, "192.168.1.0/24")
	gwA2.refresh(t, ctx, "192.168.2.0/24")
	gwB.refresh(t, ctx, "192.168.1.0/24")

	type ep struct{ real, virt net.IP }
	epOf := func(gw *gwEnv) ep {
		real := net.ParseIP(fmt.Sprintf("192.168.%d.50", gw.table.own[0].real.IP.To4()[2]))
		return ep{real: real, virt: vnet.Translate(real, gw.table.own[0].real, gw.table.own[0].vnet)}
	}
	a1, a2, b := epOf(gwA1), epOf(gwA2), epOf(gwB)

	// 路由隔离：A1 看不到 net-b；同网的 A2 可见
	if _, ok := gwA1.table.matchPeer(b.virt); ok {
		t.Fatal("A1 不应看到跨组网（net-b）路由")
	}
	if len(gwB.table.peerRoutes()) != 0 {
		t.Fatalf("net-b 仅有自身，peer routes 应为空: %v", gwB.table.peerRoutes())
	}
	if pid, ok := gwA1.table.matchPeer(a2.virt); !ok || pid != gwA2.node.Host.ID() {
		t.Fatalf("A1 应看到同网 A2 的路由")
	}

	// 同网数据面正常
	gwA1.tm.Ensure(ctx, gwA2.node.Host.ID())
	gwA2.tm.Ensure(ctx, gwA1.node.Host.ID())
	gwA2.dp.handleFromLAN(ctx, buildIPv4UDP(t, a2.real, a1.virt, 40000, 53, []byte("same-net")))
	waitUntil(t, 10*time.Second, func() bool { return gwA1.fio.lastWrite() != nil }, "同网数据面应可达")

	// 跨网 out-of-band 注入：B 的隧道上声称 net-b 虚拟段源 → 被丢弃
	gwA1.fio.reset()
	gwB.tm.Ensure(ctx, gwA1.node.Host.ID()) // 模拟 out-of-band 建连成功
	spoof := buildIPv4UDP(t, b.virt, a1.virt, 53, 40000, []byte("cross-net"))
	dropsBefore := gwA1.dp.stats.dropTunnel.Load()
	gwA1.dp.handleFromTunnel(gwB.node.Host.ID(), spoof)
	if gwA1.dp.stats.dropTunnel.Load() != dropsBefore+1 {
		t.Fatal("跨组网报文必须被丢弃")
	}
	if gwA1.fio.lastWrite() != nil {
		t.Fatal("跨组网报文不得注入 tun")
	}
}

func networkUID(t *testing.T, st registrytest.Store, id string) uint64 {
	t.Helper()
	n, err := st.GetNetworkByID(context.Background(), id)
	if err != nil {
		t.Fatalf("network %s: %v", id, err)
	}
	return n.UID
}
