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
	"github.com/lanmusec/teleporter/shared/acl"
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

// testTeamID 是测试用团队 ID（seedTestTeam 创建，Mem 自增从 1 开始）：
// Register/Sync 的团队停用检查需要真实团队记录。
const testTeamID = 1

// seedTestTeam 创建 ID=1 的测试团队（owner 用户先建），返回 owner 用户 ID。
func seedTestTeam(t *testing.T, st registrytest.Store) uint64 {
	t.Helper()
	ctx := context.Background()
	uid, err := st.CreateUser(ctx, registrytest.User{Username: "gw-test-owner"})
	if err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	if _, err := st.CreateTeamWithOwner(ctx,
		registrytest.Team{Slug: "gw-test-team", Name: "GW Test", Kind: registrytest.TeamOrg}, uid); err != nil {
		t.Fatalf("seed team: %v", err)
	}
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
	net, err := st.GetNetworkByTeamAndID(tctx, testTeamID, network)
	if errors.Is(err, registrytest.ErrNotFound) {
		if err := st.CreateNetwork(tctx, registrytest.Network{ID: network, TeamID: testTeamID}); err != nil {
			t.Fatal(err)
		}
		net, err = st.GetNetworkByTeamAndID(tctx, testTeamID, network)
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
	seedTestTeam(t, st)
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
	seedTestTeam(t, st)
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
	seedTestTeam(t, st)
	if err := st.CreateNetwork(ctx, registrytest.Network{ID: "net-b", TeamID: testTeamID}); err != nil {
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
	n, err := st.GetNetworkByTeamAndID(context.Background(), testTeamID, id)
	if err != nil {
		t.Fatalf("network %s: %v", id, err)
	}
	return n.UID
}

// TestPeeringDataplane 端到端验证 T4-B1 合并视图（Mem store + 真实 libp2p）：
// 同团队三网络 placement 互斥，A–B、B–C 为 active 直连 peer，A–C 无 peering。
// 验证跨网路由/反伪源/翻译、ACL 默认拒绝与双向放行、非 peer 隔离、
// A–B–C 非传递，以及撤销 peering 后 Sync 立即移除路由/ACL。
func TestPeeringDataplane(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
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
	ownerUID := seedTestTeam(t, st)
	for _, n := range []struct{ id, placement string }{
		{"main", "10.240.0.0/20"},
		{"net-b", "10.240.16.0/20"},
		{"net-c", "10.240.32.0/20"},
	} {
		if err := st.CreateNetwork(ctx, registrytest.Network{ID: n.id, TeamID: testTeamID, VnetPlacement: n.placement}); err != nil {
			t.Fatalf("create network %s: %v", n.id, err)
		}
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

	gwA1 := newGWEnvInNetwork(t, ctx, st, "peer-a1", regAddr, "main", "192.168.1.0/24")
	gwA2 := newGWEnvInNetwork(t, ctx, st, "peer-a2", regAddr, "main", "192.168.2.0/24")
	gwB := newGWEnvInNetwork(t, ctx, st, "peer-b1", regAddr, "net-b", "192.168.3.0/24")
	gwC := newGWEnvInNetwork(t, ctx, st, "peer-c1", regAddr, "net-c", "192.168.4.0/24")

	mainUID := networkUID(t, st, "main")
	bUID := networkUID(t, st, "net-b")
	cUID := networkUID(t, st, "net-c")

	// 同团队 peering：owner 发起后由 owner 接受（HTTP 层同此语义）。
	ab, err := st.CreatePeering(ctx, mainUID, bUID, ownerUID)
	if err != nil {
		t.Fatalf("create A-B peering: %v", err)
	}
	if _, err := st.AcceptPeering(ctx, testTeamID, ab.ID, ownerUID); err != nil {
		t.Fatalf("accept A-B peering: %v", err)
	}
	bc, err := st.CreatePeering(ctx, bUID, cUID, ownerUID)
	if err != nil {
		t.Fatalf("create B-C peering: %v", err)
	}
	if _, err := st.AcceptPeering(ctx, testTeamID, bc.ID, ownerUID); err != nil {
		t.Fatalf("accept B-C peering: %v", err)
	}

	// 重注册拉取合并视图（生产由 Sync 巡检完成）。
	for _, g := range []*gwEnv{gwA1, gwA2, gwB, gwC} {
		g.refresh(t, ctx, g.table.own[0].real.String())
	}

	hostA := net.ParseIP("192.168.1.10")
	hostA2 := net.ParseIP("192.168.2.10")
	hostB := net.ParseIP("192.168.3.10")
	hostC := net.ParseIP("192.168.4.10")
	tr := func(g *gwEnv, ip net.IP) net.IP {
		return vnet.Translate(ip, g.table.own[0].real, g.table.own[0].vnet)
	}
	virtA1, virtA2 := tr(gwA1, hostA), tr(gwA2, hostA2)
	virtB, virtC := tr(gwB, hostB), tr(gwC, hostC)

	// 合并路由：A 看到 B（含同网 A2），看不到 C；B 看到 A、C；C 看不到 A。
	if pid, ok := gwA1.table.matchPeer(virtB); !ok || pid != gwB.node.Host.ID() {
		t.Fatalf("A route to B = %s %v", pid, ok)
	}
	if pid, ok := gwA1.table.matchPeer(virtA2); !ok || pid != gwA2.node.Host.ID() {
		t.Fatalf("A route to A2 = %s %v", pid, ok)
	}
	if _, ok := gwA1.table.matchPeer(virtC); ok {
		t.Fatal("A must not route non-peer C (non-transitive)")
	}
	if pid, ok := gwB.table.matchPeer(virtC); !ok || pid != gwC.node.Host.ID() {
		t.Fatalf("B route to C = %s %v", pid, ok)
	}
	if pid, ok := gwB.table.matchPeer(virtA1); !ok || pid != gwA1.node.Host.ID() {
		t.Fatalf("B route to A = %s %v", pid, ok)
	}
	if _, ok := gwC.table.matchPeer(virtA1); ok {
		t.Fatal("C must not route non-peer A")
	}

	// ACL 默认拒绝：合并规则为空时 A→B 丢弃。
	eng, err := buildACL(gwA1.client.State())
	if err != nil {
		t.Fatal(err)
	}
	gwA1.dp.setACL(eng)
	gwA1.dp.handleFromLAN(ctx, buildIPv4UDP(t, hostA, virtB, 40000, 53, []byte("deny")))
	if gwA1.dp.stats.dropACL.Load() != 1 {
		t.Fatalf("default deny dropACL = %d, want 1", gwA1.dp.stats.dropACL.Load())
	}

	// 双向分别放行：A 网规则 + B 网规则合并下发。
	ownVnetCIDR := gwA1.table.own[0].vnet.String()
	bVnetCIDR := gwB.table.own[0].vnet.String()
	if _, _, err := st.PutACL(ctx, acl.Rule{
		NetworkUID: mainUID, SourceVNet: ownVnetCIDR, DestVNet: bVnetCIDR, Protocol: "tcp", Ports: "8080",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutACL(ctx, acl.Rule{
		NetworkUID: bUID, SourceVNet: bVnetCIDR, DestVNet: ownVnetCIDR, Protocol: "tcp", Ports: "8080",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutACL(ctx, acl.Rule{
		NetworkUID: bUID, SourceVNet: bVnetCIDR, DestVNet: ownVnetCIDR, Protocol: "tcp", Ports: "9999",
	}); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*gwEnv{gwA1, gwB} {
		g.refresh(t, ctx, g.table.own[0].real.String())
		e, err := buildACL(g.client.State())
		if err != nil {
			t.Fatal(err)
		}
		g.dp.setACL(e)
	}

	gwA1.tm.Ensure(ctx, gwB.node.Host.ID())
	gwB.tm.Ensure(ctx, gwA1.node.Host.ID())

	// A→B TCP/8080：SNAT 为 A 虚拟段，B 侧 DNAT 回真实网段。
	gwB.fio.reset()
	gwA1.dp.handleFromLAN(ctx, mkTCPWithPorts(t, hostA, virtB, 40000, 8080, 0x02))
	waitUntil(t, 10*time.Second, func() bool { return gwB.fio.lastWrite() != nil }, "A->B tcp/8080 not delivered")
	out := gwB.fio.lastWrite()
	h, err := parseIPv4(out)
	if err != nil {
		t.Fatal(err)
	}
	if net.IP(h.src[:]).String() != virtA1.String() || net.IP(h.dst[:]).String() != hostB.String() {
		t.Fatalf("B side translation = %s -> %s, want %s -> %s", h.src, h.dst, virtA1, hostB)
	}
	verifyChecksums(t, out)

	// B→A TCP/8080 新流：依赖 B 网下发的反向规则。
	gwA1.fio.reset()
	gwB.dp.handleFromLAN(ctx, mkTCPWithPorts(t, hostB, virtA1, 40001, 8080, 0x02))
	waitUntil(t, 10*time.Second, func() bool { return gwA1.fio.lastWrite() != nil }, "B->A tcp/8080 not delivered")
	out = gwA1.fio.lastWrite()
	h, err = parseIPv4(out)
	if err != nil {
		t.Fatal(err)
	}
	if net.IP(h.src[:]).String() != virtB.String() || net.IP(h.dst[:]).String() != hostA.String() {
		t.Fatalf("A side translation = %s -> %s, want %s -> %s", h.src, h.dst, virtB, hostA)
	}

	// 非传递：A 无 C 路由，LAN 包直接丢弃；即使注入 B，B 也不 DNAT 到 C。
	lanDrops := gwA1.dp.stats.dropLAN.Load()
	gwA1.dp.handleFromLAN(ctx, buildIPv4UDP(t, hostA, virtC, 40002, 53, []byte("to-c")))
	if gwA1.dp.stats.dropLAN.Load() != lanDrops+1 {
		t.Fatal("A->C must be dropped (non-transitive)")
	}
	gwB.fio.reset()
	tunDrops := gwB.dp.stats.dropTunnel.Load()
	gwB.dp.handleFromTunnel(gwA1.node.Host.ID(), buildIPv4UDP(t, virtA1, virtC, 40003, 53, []byte("transit")))
	if gwB.dp.stats.dropTunnel.Load() != tunDrops+1 || gwB.fio.lastWrite() != nil {
		t.Fatal("B must not transit A->C")
	}

	// 非 peer 网络 C out-of-band 注入 A：源不属于任何已下发路由 → 拒绝。
	gwA1.fio.reset()
	tunDrops = gwA1.dp.stats.dropTunnel.Load()
	gwA1.dp.handleFromTunnel(gwC.node.Host.ID(), buildIPv4UDP(t, virtC, virtA1, 40004, 53, []byte("c-inject")))
	if gwA1.dp.stats.dropTunnel.Load() != tunDrops+1 || gwA1.fio.lastWrite() != nil {
		t.Fatal("non-peer C source must be rejected")
	}

	// 撤销 A–B peering：Sync 立即移除 peer 路由与 B 网 ACL。
	if _, err := st.RevokePeering(ctx, testTeamID, ab.ID); err != nil {
		t.Fatalf("revoke A-B: %v", err)
	}
	syncGW := func(g *gwEnv) {
		changed, err := g.client.Sync(ctx)
		if err != nil {
			t.Fatalf("sync %s: %v", g.node.Host.ID(), err)
		}
		if !changed {
			t.Fatalf("sync %s: revision not updated after revoke", g.node.Host.ID())
		}
		table, err := buildRouteTable(g.node.Host.ID(), g.client.State())
		if err != nil {
			t.Fatal(err)
		}
		g.table = table
		g.dp.setTable(table)
		e, err := buildACL(g.client.State())
		if err != nil {
			t.Fatal(err)
		}
		g.dp.setACL(e)
	}
	syncGW(gwA1)
	syncGW(gwB)

	if _, ok := gwA1.table.matchPeer(virtB); ok {
		t.Fatal("revoked peer route still present on A")
	}
	if _, ok := gwB.table.matchPeer(virtA1); ok {
		t.Fatal("revoked peer route still present on B")
	}
	if engA, err := buildACL(gwA1.client.State()); err != nil {
		t.Fatal(err)
	} else if engA.RuleCount() != 1 {
		t.Fatalf("A ACL rules after revoke = %d, want 1 (B rules removed)", engA.RuleCount())
	}

	gwA1.fio.reset()
	lanDrops = gwA1.dp.stats.dropLAN.Load()
	gwA1.dp.handleFromLAN(ctx, buildIPv4UDP(t, hostA, virtB, 40005, 53, []byte("revoked")))
	if gwA1.dp.stats.dropLAN.Load() != lanDrops+1 || gwA1.fio.lastWrite() != nil {
		t.Fatal("outbound to revoked peer must be dropped")
	}
	tunDrops = gwA1.dp.stats.dropTunnel.Load()
	gwA1.dp.handleFromTunnel(gwB.node.Host.ID(), buildIPv4UDP(t, virtB, virtA1, 40006, 53, []byte("revoked-in")))
	if gwA1.dp.stats.dropTunnel.Load() != tunDrops+1 || gwA1.fio.lastWrite() != nil {
		t.Fatal("inbound from revoked peer must be dropped")
	}
}
