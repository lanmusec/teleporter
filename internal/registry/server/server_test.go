package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/njarr/overlink/internal/acl"
	"github.com/njarr/overlink/internal/p2p"
	"github.com/njarr/overlink/internal/protocol"
	"github.com/njarr/overlink/internal/regclient"
	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/vnet"
)

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type testEnv struct {
	srvNode *p2p.Node
	store   *store.Mem
}

// testTeamID 是测试用团队 ID（newTestEnv 首启创建，Mem 自增从 1 开始）：
// 认证关闭的协议测试只要求 TeamID 非零，但停用语义需要真实团队记录。
const testTeamID = 1

func newTestEnv(t *testing.T, ttl time.Duration) *testEnv {
	t.Helper()
	node, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "srv.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          discardLog(),
	})
	if err != nil {
		t.Fatalf("server node: %v", err)
	}
	t.Cleanup(func() { node.Close() })

	pool, err := vnet.ParsePool("10.240.0.0/12")
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMem()
	// 种子团队 ID=1，供 Register/Sync 的团队停用检查使用。
	ownerID, err := st.CreateUser(context.Background(), store.User{Username: "test-owner"})
	if err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	if _, err := st.CreateTeamWithOwner(context.Background(),
		store.Team{Slug: "test-team", Name: "Test Team", Kind: store.TeamOrg}, ownerID); err != nil {
		t.Fatalf("seed team: %v", err)
	}
	srv, err := New(Options{
		Host:       node.Host,
		Store:      st,
		TTL:        ttl,
		VnetSpace:  pool,
		SweepEvery: 50 * time.Millisecond,
		Log:        discardLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Run(ctx)

	return &testEnv{srvNode: node, store: st}
}

func (e *testEnv) endpoint() string {
	return e.srvNode.Host.Addrs()[0].String() + "/p2p/" + e.srvNode.Host.ID().String()
}

// network 建网（如不存在）并返回网络记录（含 UID）。
func (e *testEnv) network(t *testing.T, name string) store.Network {
	t.Helper()
	ctx := context.Background()
	n, err := e.store.GetNetworkByTeamAndID(ctx, testTeamID, name)
	if err == nil {
		return n
	}
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.store.CreateNetwork(ctx, store.Network{ID: name, TeamID: testTeamID}); err != nil {
		t.Fatal(err)
	}
	n, err = e.store.GetNetworkByTeamAndID(ctx, testTeamID, name)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// ensureNetwork 建网（如不存在）；节点虚拟段从 vnet_space 按网络独立分配。
func (e *testEnv) ensureNetwork(t *testing.T, network string) {
	t.Helper()
	e.network(t, network)
}

// mintToken 确保网络存在并签发一个多次使用的测试 token（直接写 store，绕过管理 API）。
func (e *testEnv) mintToken(t *testing.T, network string) string {
	t.Helper()
	e.ensureNetwork(t, network)
	return e.mintTokenFor(t, network, 100, time.Hour)
}

// mintTokenFor 在指定网络上签发指定配额/有效期的 token。
func (e *testEnv) mintTokenFor(t *testing.T, network string, uses int, ttl time.Duration) string {
	t.Helper()
	ctx := context.Background()
	net := e.network(t, network)
	plain := fmt.Sprintf("ol-enr-%s-%d", network, time.Now().UnixNano())
	sum := sha256.Sum256([]byte(plain))
	if err := e.store.CreateToken(ctx, store.Token{
		ID: plain, NetworkUID: net.UID, ExpiresAt: time.Now().Add(ttl), UsesLeft: uses, CreatedAt: time.Now(),
	}, sum[:]); err != nil {
		t.Fatal(err)
	}
	return plain
}

func newTestClient(t *testing.T, env *testEnv) (*regclient.Client, *p2p.Node) {
	t.Helper()
	node, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(t.TempDir(), "cli.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          discardLog(),
	})
	if err != nil {
		t.Fatalf("client node: %v", err)
	}
	t.Cleanup(func() { node.Close() })

	client, err := regclient.New(node.Host, []string{env.endpoint()}, time.Second, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	return client, node
}

func TestRegisterRenewLookupExpiry(t *testing.T) {
	ttl := 500 * time.Millisecond
	env := newTestEnv(t, ttl)
	cli, cliNode := newTestClient(t, env)
	ctx := context.Background()

	resp, err := cli.Register(ctx, regclient.Params{
		EnrollToken:      env.mintToken(t, "net-a"),
		ReachableSubnets: []string{"192.168.1.0/24"},
		Version:          "test",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if resp.Network != "net-a" {
		t.Fatalf("network = %q, want net-a（由 token 指派）", resp.Network)
	}
	if len(resp.Vnets) != 1 {
		t.Fatalf("vnets = %+v", resp.Vnets)
	}
	v := resp.Vnets[0]
	if v.RealSubnet != "192.168.1.0/24" || v.VnetCidr != "10.240.0.0/24" || v.GatewayVip != "10.240.0.1" {
		t.Fatalf("assignment = %+v", v)
	}
	if resp.Revision == 0 || len(resp.Routes) != 1 {
		t.Fatalf("revision=%d routes=%d", resp.Revision, len(resp.Routes))
	}

	if err := cli.Renew(ctx); err != nil {
		t.Fatalf("renew: %v", err)
	}

	lresp, err := cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_LookupPeer{
		LookupPeer: &protocol.LookupPeerReq{PeerId: []byte(cliNode.Host.ID())},
	}})
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	lk := lresp.GetLookupPeer()
	if lk == nil || lk.PeerId == nil {
		t.Fatalf("lookup resp = %+v", lresp)
	}
	if lk.Addrs[0] == "" || lk.ReachableSubnets[0] != "192.168.1.0/24" || lk.Vnets[0].VnetCidr != "10.240.0.0/24" {
		t.Fatalf("lookup fields = %+v", lk)
	}

	waitFor(t, 3*time.Second, func() bool {
		nodes, err := env.store.ListNodes(ctx)
		return err == nil && len(nodes) == 0
	}, "node should expire after lease TTL")

	_, err = cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_LookupPeer{
		LookupPeer: &protocol.LookupPeerReq{PeerId: []byte(cliNode.Host.ID())},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "not_registered" {
		t.Fatalf("lookup after expiry: err = %v, want not_registered（查询方自身也已被摘除）", err)
	}
	if err := cli.Renew(ctx); !errors.As(err, &regErr) || regErr.Code != "not_registered" {
		t.Fatalf("renew after expiry: err = %v, want not_registered", err)
	}
}

func TestDuplicateRealSubnetAcrossNetworks(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cliA, _ := newTestClient(t, env)
	cliB, _ := newTestClient(t, env)
	ctx := context.Background()

	tokA := env.mintToken(t, "net-a")
	tokB := env.mintToken(t, "net-b")

	respA, err := cliA.Register(ctx, regclient.Params{EnrollToken: tokA, ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	respB, err := cliB.Register(ctx, regclient.Params{EnrollToken: tokB, ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err) // 跨组网相同真实网段是核心场景，必须允许
	}
	// vnet_space 每网络独立使用：两个网络可以复用相同虚拟段（互不影响）。
	if respA.Vnets[0].VnetCidr != respB.Vnets[0].VnetCidr {
		t.Fatalf("each network independently allocates from vnet_space: %s vs %s",
			respA.Vnets[0].VnetCidr, respB.Vnets[0].VnetCidr)
	}
	if len(respB.Routes) != 1 {
		t.Fatalf("routes = %d, want 1（组网隔离：B 不应看到 A 的路由）", len(respB.Routes))
	}

	// 同组网内重复真实网段被拒绝（同一多用途 token 的新身份）
	cliC, _ := newTestClient(t, env)
	if _, err := cliC.Register(ctx, regclient.Params{EnrollToken: tokA, ReachableSubnets: []string{"192.168.1.0/24"}}); err == nil {
		t.Fatal("同组网内重叠真实网段必须被拒绝")
	}
}

func TestReRegisterKeepsVnet(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	subnets := []string{"192.168.1.0/24", "192.168.2.0/24"}

	first, err := cli.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), ReachableSubnets: subnets})
	if err != nil {
		t.Fatal(err)
	}
	// 重注册免 token（中心凭 known_peers 识别身份与归属）
	second, err := cli.Register(ctx, regclient.Params{ReachableSubnets: subnets})
	if err != nil {
		t.Fatal(err)
	}
	for i := range first.Vnets {
		if first.Vnets[i].VnetCidr != second.Vnets[i].VnetCidr {
			t.Fatalf("vnet changed on re-register: %s -> %s", first.Vnets[i].VnetCidr, second.Vnets[i].VnetCidr)
		}
	}
	if second.Revision <= first.Revision {
		t.Fatalf("revision must increase: %d -> %d", first.Revision, second.Revision)
	}
}

// TestSubnetDriftKeepsCenterValue 声明漂移以中心为准：已有节点记录的网段不被重注册声明改写。
func TestSubnetDriftKeepsCenterValue(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, cliNode := newTestClient(t, env)
	ctx := context.Background()

	first, err := cli.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	// 声明漂移：改为 192.168.9.0/24 重注册 → 中心保持原值与原虚拟段
	second, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.9.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Vnets) != 1 || second.Vnets[0].RealSubnet != "192.168.1.0/24" || second.Vnets[0].VnetCidr != first.Vnets[0].VnetCidr {
		t.Fatalf("漂移应以中心为准: first=%+v second=%+v", first.Vnets, second.Vnets)
	}
	node, err := env.store.GetNode(ctx, cliNode.Host.ID().String())
	if err != nil {
		t.Fatal(err)
	}
	if len(node.ReachableSubnets) != 1 || node.ReachableSubnets[0] != "192.168.1.0/24" {
		t.Fatalf("中心存储不应被漂移改写: %v", node.ReachableSubnets)
	}
}

func TestRenewBeforeRegister(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)

	err := cli.Renew(context.Background())
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "not_registered" {
		t.Fatalf("err = %v, want not_registered", err)
	}
}

func TestPeerMismatchRejected(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)

	_, err := cli.Call(context.Background(), &protocol.Request{Kind: &protocol.Request_Register{
		Register: &protocol.RegisterReq{
			PeerId:           []byte("not-the-connection-peer"),
			ReachableSubnets: []string{"192.168.1.0/24"},
		},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "peer_mismatch" {
		t.Fatalf("err = %v, want peer_mismatch", err)
	}
}

func TestRegisterRejectsBadSubnets(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	tok := env.mintToken(t, "net-a")

	cases := []struct {
		name   string
		subnet string
		code   string
	}{
		{"invalid cidr", "192.168.1.1", "bad_request"},
		{"overlaps pool", "10.240.5.0/24", "vnet_allocation_failed"},
		{"too small mask", "192.168.1.0/31", "vnet_allocation_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cli.Register(ctx, regclient.Params{EnrollToken: tok, ReachableSubnets: []string{tc.subnet}})
			var regErr *regclient.RegistryError
			if !errors.As(err, &regErr) || regErr.Code != tc.code {
				t.Fatalf("err = %v, want code %s", err, tc.code)
			}
		})
	}
}

func TestRegisterAndListRelays(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, node := newTestClient(t, env)
	ctx := context.Background()

	// 中心配置中继 region/配额（登记方不再自报）
	if err := env.store.UpdateRelayConfig(ctx, store.RelayConfig{
		Region: "test", MaxReservations: 7, CircuitDurationSec: 60, CircuitDataBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}

	rc, err := cli.RegisterRelay(ctx)
	if err != nil {
		t.Fatalf("register relay: %v", err)
	}
	if rc == nil || rc.Region != "test" || rc.MaxReservations != 7 || rc.CircuitDurationSec != 60 {
		t.Fatalf("relay config resp = %+v", rc)
	}
	relays, err := cli.ListRelays(ctx)
	if err != nil {
		t.Fatalf("list relays: %v", err)
	}
	if len(relays) != 1 {
		t.Fatalf("relays = %+v", relays)
	}
	r := relays[0]
	if peer.ID(r.PeerId) != node.Host.ID() || r.Region != "test" || r.MaxReservations != 7 || len(r.Addrs) == 0 {
		t.Fatalf("relay = %+v（region/配额应来自中心配置）", r)
	}

	_, err = cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_RegisterRelay{
		RegisterRelay: &protocol.RegisterRelayReq{PeerId: []byte("not-the-connection-peer")},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "peer_mismatch" {
		t.Fatalf("register relay with wrong peer: err = %v, want peer_mismatch", err)
	}
}

// TestNodeConfigDelivery 覆盖 C2 验收：网络默认 ⊕ 节点覆盖合成下发；
// 配置变更走 revision 同步通道（Sync 携带新配置）。
func TestNodeConfigDelivery(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, cliNode := newTestClient(t, env)
	ctx := context.Background()

	// 首次注册：系统默认配置（种子）+ 声明网段
	resp, err := cli.Register(ctx, regclient.Params{
		EnrollToken:      env.mintToken(t, "net-a"),
		ReachableSubnets: []string{"192.168.1.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := resp.Config
	if cfg == nil {
		t.Fatal("RegisterResp 应携带完整 NodeConfig")
	}
	if cfg.RenewIntervalSec != 20 || cfg.TunMtu != 1350 || !cfg.MssClamp || !cfg.DatapathEnabled {
		t.Fatalf("系统默认配置 = %+v", cfg)
	}
	if len(cfg.ReachableSubnets) != 1 || cfg.ReachableSubnets[0] != "192.168.1.0/24" || cfg.Network != "net-a" {
		t.Fatalf("config 网段/归属 = %+v", cfg)
	}

	// 网络默认配置调整 → 重注册（免 token）即生效
	netA := env.network(t, "net-a")
	nc := store.SystemDefaultConfig()
	nc.RenewIntervalSec = 5
	nc.MSSClamp = false
	if _, err := env.store.UpdateNetworkConfig(ctx, netA.UID, nc); err != nil {
		t.Fatal(err)
	}
	resp2, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Config.RenewIntervalSec != 5 || resp2.Config.MssClamp {
		t.Fatalf("网络默认配置未生效: %+v", resp2.Config)
	}
	if resp2.Config.ConfigRevision == 0 {
		t.Fatal("config_revision 应随配置变更递增")
	}

	// 节点覆盖：只改指定项（tun_mtu + mss 回开），网段纠偏（override 网段成为权威）
	mtu := uint32(1400)
	mss := true
	ov := store.NodeConfigOverride{TunMTU: &mtu, MSSClamp: &mss, ReachableSubnets: []string{"192.168.9.0/24"}}
	if _, err := env.store.PutNodeConfig(ctx, cliNode.Host.ID().String(), netA.UID, ov); err != nil {
		t.Fatal(err)
	}
	resp3, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	c3 := resp3.Config
	if c3.TunMtu != 1400 || !c3.MssClamp || c3.RenewIntervalSec != 5 {
		t.Fatalf("节点覆盖合成错误: %+v", c3)
	}
	if len(c3.ReachableSubnets) != 1 || c3.ReachableSubnets[0] != "192.168.9.0/24" {
		t.Fatalf("override 网段应成为权威: %+v", c3)
	}
	if len(resp3.Vnets) != 1 || resp3.Vnets[0].RealSubnet != "192.168.9.0/24" {
		t.Fatalf("虚拟段应按 override 网段分配: %+v", resp3.Vnets)
	}

	// Sync 也携带最新配置
	syncResp, err := cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	sc := syncResp.GetSync().Config
	if sc == nil || sc.TunMtu != 1400 || sc.ConfigRevision != c3.ConfigRevision {
		t.Fatalf("Sync 配置 = %+v，want 与注册一致", sc)
	}
}

func TestSyncDeliversACL(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()

	resp, err := cli.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Acl) != 0 {
		t.Fatalf("expected no acl initially, got %d", len(resp.Acl))
	}

	netA := env.network(t, "net-a")
	rule, _, err := env.store.PutACL(ctx, acl.Rule{
		NetworkUID: netA.UID, SourceVNet: "10.240.0.0/24", DestVNet: "10.240.1.0/24", Protocol: "tcp", Ports: "8080",
	})
	if err != nil {
		t.Fatal(err)
	}

	syncResp, err := cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{
		Sync: &protocol.SyncReq{SinceRevision: resp.Revision},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sr := syncResp.GetSync()
	if sr == nil || len(sr.Acl) != 1 {
		t.Fatalf("sync resp = %+v", syncResp)
	}
	if sr.Acl[0].Id != rule.ID || sr.Acl[0].SourceVnet != "10.240.0.0/24" || sr.Acl[0].Ports != "8080" {
		t.Fatalf("acl rule = %+v", sr.Acl[0])
	}
	if sr.Revision <= resp.Revision {
		t.Fatalf("sync revision %d should exceed register revision %d", sr.Revision, resp.Revision)
	}

	// 重新注册也应携带最新 ACL（免 token）
	resp2, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp2.Acl) != 1 {
		t.Fatalf("re-register acl = %d", len(resp2.Acl))
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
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

func TestRegisterUnknownNetwork(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()

	// token 指向从未创建的组网（如建网后被删）；Mem 不做引用校验，
	// 注册时解析 network_uid 失败应返回 network_not_found。
	plain := "ol-enr-ghost"
	sum := sha256.Sum256([]byte(plain))
	if err := env.store.CreateToken(ctx, store.Token{
		ID: "tok-ghost", NetworkUID: 999999, ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, sum[:]); err != nil {
		t.Fatal(err)
	}
	_, err := cli.Register(ctx, regclient.Params{EnrollToken: plain, ReachableSubnets: []string{"192.168.1.0/24"}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "network_not_found" {
		t.Fatalf("err = %v, want network_not_found", err)
	}
}

// TestEnrollmentRequiredAndTokenLifecycle 覆盖 C1 准入验收：
// 无 token 一律拒绝；无效/过期/耗尽分类拒绝；吊销后再入网被拒；重注册免 token。
func TestEnrollmentRequiredAndTokenLifecycle(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	ctx := context.Background()
	var regErr *regclient.RegistryError

	// 无 token 且未知身份 → not_enrolled
	cli, _ := newTestClient(t, env)
	_, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "not_enrolled" {
		t.Fatalf("err = %v, want not_enrolled", err)
	}

	// 无效 token → token_invalid
	_, err = cli.Register(ctx, regclient.Params{EnrollToken: "ol-enr-nope", ReachableSubnets: []string{"192.168.1.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "token_invalid" {
		t.Fatalf("err = %v, want token_invalid", err)
	}

	// 过期 token → token_expired
	env.ensureNetwork(t, "net-x")
	expired := env.mintTokenFor(t, "net-x", 1, -time.Minute)
	_, err = cli.Register(ctx, regclient.Params{EnrollToken: expired, ReachableSubnets: []string{"192.168.1.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "token_expired" {
		t.Fatalf("err = %v, want token_expired", err)
	}

	// 单次 token：首次注册成功并指派网络
	once := env.mintTokenFor(t, "net-x", 1, time.Hour)
	cli2, cli2Node := newTestClient(t, env)
	resp, err := cli2.Register(ctx, regclient.Params{EnrollToken: once, ReachableSubnets: []string{"192.168.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Network != "net-x" {
		t.Fatalf("network = %q, want net-x", resp.Network)
	}

	// 重注册免 token
	if _, err := cli2.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.2.0/24"}}); err != nil {
		t.Fatalf("tokenless re-register: %v", err)
	}

	// 吊销（删 known_peers + 节点记录）→ 重启再入网被拒
	peerID := cli2Node.Host.ID().String()
	if err := env.store.DeleteKnownPeer(ctx, peerID); err != nil {
		t.Fatal(err)
	}
	if err := env.store.DeleteNode(ctx, peerID); err != nil {
		t.Fatal(err)
	}
	// 凭已耗尽的旧 token → token_exhausted
	_, err = cli2.Register(ctx, regclient.Params{EnrollToken: once, ReachableSubnets: []string{"192.168.2.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "token_exhausted" {
		t.Fatalf("err = %v, want token_exhausted", err)
	}
	// 无 token → not_enrolled（吊销后必须新 token）
	_, err = cli2.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.2.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "not_enrolled" {
		t.Fatalf("err = %v, want not_enrolled", err)
	}
	// 新 token → 可重新入网（虚拟段重新分配）
	fresh := env.mintTokenFor(t, "net-x", 1, time.Hour)
	if _, err := cli2.Register(ctx, regclient.Params{EnrollToken: fresh, ReachableSubnets: []string{"192.168.2.0/24"}}); err != nil {
		t.Fatalf("re-enroll with fresh token: %v", err)
	}
}

func TestNetworkIsolation(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	ctx := context.Background()
	tokA := env.mintToken(t, "net-a")
	tokB := env.mintToken(t, "net-b")

	cliA1, nodeA1 := newTestClient(t, env)
	cliA2, _ := newTestClient(t, env)
	cliB1, nodeB1 := newTestClient(t, env)

	if _, err := cliA1.Register(ctx, regclient.Params{EnrollToken: tokA, ReachableSubnets: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatal(err)
	}
	respA2, err := cliA2.Register(ctx, regclient.Params{EnrollToken: tokA, ReachableSubnets: []string{"192.168.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	respB1, err := cliB1.Register(ctx, regclient.Params{EnrollToken: tokB, ReachableSubnets: []string{"192.168.3.0/24"}})
	if err != nil {
		t.Fatal(err)
	}

	// 注册响应只含本网路由
	if len(respA2.Routes) != 2 {
		t.Fatalf("A2 routes = %d, want 2（本网 A1+A2）", len(respA2.Routes))
	}
	if len(respB1.Routes) != 1 {
		t.Fatalf("B1 routes = %d, want 1（只含自身，隔离到 net-b）", len(respB1.Routes))
	}
	if respB1.Network != "net-b" {
		t.Fatalf("B1 network = %q", respB1.Network)
	}

	// 跨网 lookup 与"不存在"同响应（不可探测）
	_, err = cliA1.Call(ctx, &protocol.Request{Kind: &protocol.Request_LookupPeer{
		LookupPeer: &protocol.LookupPeerReq{PeerId: []byte(nodeB1.Host.ID())},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "not_found" {
		t.Fatalf("cross-network lookup err = %v, want not_found", err)
	}
	// 同网 lookup 正常
	if _, err := cliA1.Call(ctx, &protocol.Request{Kind: &protocol.Request_LookupPeer{
		LookupPeer: &protocol.LookupPeerReq{PeerId: []byte(nodeA1.Host.ID())},
	}}); err != nil {
		t.Fatalf("same-network lookup: %v", err)
	}

	// ACL 按网下发：net-b 的规则不会出现在 net-a 的同步里，反之亦然
	netA := env.network(t, "net-a")
	netB := env.network(t, "net-b")
	if _, _, err := env.store.PutACL(ctx, acl.Rule{NetworkUID: netB.UID, SourceVNet: "*", DestVNet: "*", Protocol: "any"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.store.PutACL(ctx, acl.Rule{NetworkUID: netA.UID, SourceVNet: "*", DestVNet: "*", Protocol: "icmp"}); err != nil {
		t.Fatal(err)
	}
	syncA, err := cliA1.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(syncA.GetSync().Acl); n != 1 || syncA.GetSync().Acl[0].Protocol != "icmp" {
		t.Fatalf("net-a sync acl = %+v, want 仅本网 icmp 规则", syncA.GetSync().Acl)
	}
	syncB, err := cliB1.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(syncB.GetSync().Acl); n != 1 || syncB.GetSync().Acl[0].Protocol != "any" {
		t.Fatalf("net-b sync acl = %+v, want 仅本网 any 规则", syncB.GetSync().Acl)
	}
}

// TestSuspendedTeamRejectsRegisterAndSync 覆盖 T4-A1 控制面停用：团队停用后
// Register/Sync 返回 network_suspended；恢复后重新注册/同步成功（会话/令牌
// 撤销属 HTTP 层，见 httpapi 平台测试）。
func TestSuspendedTeamRejectsRegisterAndSync(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	var regErr *regclient.RegistryError

	resp, err := cli.Register(ctx, regclient.Params{
		EnrollToken:      env.mintToken(t, "net-a"),
		ReachableSubnets: []string{"192.168.1.0/24"},
	})
	if err != nil {
		t.Fatalf("initial register: %v", err)
	}
	if err := env.store.SetTeamSuspended(ctx, testTeamID, true, "abuse", 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, err = cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "network_suspended" {
		t.Fatalf("register suspended = %v, want network_suspended", err)
	}
	_, err = cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{
		Sync: &protocol.SyncReq{SinceRevision: resp.Revision},
	}})
	if !errors.As(err, &regErr) || regErr.Code != "network_suspended" {
		t.Fatalf("sync suspended = %v, want network_suspended", err)
	}
	// 停用不删除节点/路由；恢复后按 known peer 重新注册并同步。
	if err := env.store.SetTeamSuspended(ctx, testTeamID, false, "", 0, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatalf("register after resume: %v", err)
	}
	if _, err := cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{
		Sync: &protocol.SyncReq{},
	}}); err != nil {
		t.Fatalf("sync after resume: %v", err)
	}
}

// TestSuspendedTeamEnrollmentDoesNotConsumeToken 停用团队在注册解析阶段即拒绝：
// 不消耗 enroll token，也不创建 known_peers 绑定。
func TestSuspendedTeamEnrollmentDoesNotConsumeToken(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, cliNode := newTestClient(t, env)
	ctx := context.Background()
	tok := env.mintToken(t, "net-a")
	if err := env.store.SetTeamSuspended(ctx, testTeamID, true, "abuse", 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	var regErr *regclient.RegistryError
	_, err := cli.Register(ctx, regclient.Params{
		EnrollToken:      tok,
		ReachableSubnets: []string{"192.168.1.0/24"},
	})
	if !errors.As(err, &regErr) || regErr.Code != "network_suspended" {
		t.Fatalf("register suspended team = %v, want network_suspended", err)
	}
	sum := sha256.Sum256([]byte(tok))
	pre, err := env.store.GetTokenByHash(ctx, sum[:])
	if err != nil {
		t.Fatalf("token disappeared: %v", err)
	}
	if pre.UsesLeft != 100 || len(pre.UsedBy) != 0 {
		t.Fatalf("token consumed on suspended team: %+v", pre)
	}
	if _, err := env.store.GetKnownPeer(ctx, cliNode.Host.ID().String()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("known peer bound on suspended team: %v", err)
	}
}

// TestRevokeTeamNodesRejectsReRegister 显式硬处置后：节点/路由/known_peers/
// enroll token 全部清除，网关重注册被拒（须新 token）。
func TestRevokeTeamNodesRejectsReRegister(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	ctx := context.Background()
	cli, cliNode := newTestClient(t, env)
	tok := env.mintToken(t, "revoke-net")
	if _, err := cli.Register(ctx, regclient.Params{
		EnrollToken:      tok,
		ReachableSubnets: []string{"192.168.77.0/24"},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	peerID := cliNode.Host.ID().String()
	if _, err := env.store.GetKnownPeer(ctx, peerID); err != nil {
		t.Fatalf("known peer after register: %v", err)
	}

	n, err := env.store.RevokeTeamNodes(ctx, testTeamID)
	if err != nil || n != 1 {
		t.Fatalf("RevokeTeamNodes = %d, %v; want 1, nil", n, err)
	}
	if nodes, _ := env.store.ListNodes(ctx); len(nodes) != 0 {
		t.Fatalf("nodes after revoke = %+v", nodes)
	}
	if routes, _ := env.store.Routes(ctx); len(routes) != 0 {
		t.Fatalf("routes after revoke = %+v", routes)
	}
	if known, _ := env.store.ListKnownPeers(ctx); len(known) != 0 {
		t.Fatalf("known peers after revoke = %+v", known)
	}

	var regErr *regclient.RegistryError
	// 无 token 重注册 → not_enrolled（known_peers 已删）。
	_, err = cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.77.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "not_enrolled" {
		t.Fatalf("re-register after revoke = %v, want not_enrolled", err)
	}
	// 旧 enroll token 一并撤销 → token_invalid。
	_, err = cli.Register(ctx, regclient.Params{
		EnrollToken:      tok,
		ReachableSubnets: []string{"192.168.77.0/24"},
	})
	if !errors.As(err, &regErr) || regErr.Code != "token_invalid" {
		t.Fatalf("register with revoked token = %v, want token_invalid", err)
	}
}
