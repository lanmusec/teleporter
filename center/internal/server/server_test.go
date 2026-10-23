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

	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/proxyacl"
	"github.com/lanmusec/teleporter/shared/regclient"
)

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type testEnv struct {
	srvNode *p2p.Node
	store   *store.Mem
	ownerID uint64
}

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

	st := store.NewMem()
	ownerID, err := st.CreateUser(context.Background(), store.User{
		Username: "test-owner", Role: store.UserRoleAdmin,
	})
	if err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	srv, err := New(Options{
		Host:       node.Host,
		Store:      st,
		TTL:        ttl,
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

	return &testEnv{srvNode: node, store: st, ownerID: ownerID}
}

func (e *testEnv) endpoint() string {
	return e.srvNode.Host.Addrs()[0].String() + "/p2p/" + e.srvNode.Host.ID().String()
}

// network 建网（如不存在）并返回网络记录（含 UID）。
func (e *testEnv) network(t *testing.T, id string) store.Network {
	t.Helper()
	ctx := context.Background()
	n, err := e.store.GetNetworkByID(ctx, id)
	if err == nil {
		return n
	}
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.store.CreateNetwork(ctx, store.Network{ID: id, Name: id, OwnerUserID: e.ownerID}); err != nil {
		t.Fatal(err)
	}
	n, err = e.store.GetNetworkByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *testEnv) ensureNetwork(t *testing.T, network string) {
	t.Helper()
	e.network(t, network)
}

// mintToken 确保网络存在并签发一个多次使用的测试 token（直接写 store）。
func (e *testEnv) mintToken(t *testing.T, network string) string {
	t.Helper()
	e.ensureNetwork(t, network)
	return e.mintTokenFor(t, network, 100, time.Hour)
}

func (e *testEnv) mintTokenFor(t *testing.T, network string, uses int, ttl time.Duration) string {
	t.Helper()
	ctx := context.Background()
	net := e.network(t, network)
	plain := fmt.Sprintf("tp-enr-%s-%d", network, time.Now().UnixNano())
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

func TestRegisterRenewLookupExpiry(t *testing.T) {
	ttl := 500 * time.Millisecond
	env := newTestEnv(t, ttl)
	cli, cliNode := newTestClient(t, env)
	ctx := context.Background()

	resp, err := cli.Register(ctx, regclient.Params{
		EnrollToken: env.mintToken(t, "net-a"),
		EgressCIDRs: []string{"192.168.1.0/24"},
		Version:     "test",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if resp.Network != "net-a" {
		t.Fatalf("network = %q, want net-a（由 token 指派）", resp.Network)
	}
	if resp.Config == nil || len(resp.Config.EgressCidrs) != 1 || resp.Config.EgressCidrs[0] != "192.168.1.0/24" {
		t.Fatalf("config egress = %+v", resp.Config)
	}
	if resp.Config.Proxy == nil || resp.Config.Proxy.MaxStreams == 0 || !resp.Config.Proxy.UdpEnabled {
		t.Fatalf("proxy config = %+v", resp.Config.GetProxy())
	}
	if len(resp.CenterPublicKey) == 0 || resp.DeviceRevocations == nil {
		t.Fatalf("proxy metadata missing: %+v", resp)
	}
	if resp.Revision == 0 || len(resp.ProxyAcl) != 0 {
		t.Fatalf("revision=%d proxy_acl=%d", resp.Revision, len(resp.ProxyAcl))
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
	if lk.Addrs[0] == "" || len(lk.EgressCidrs) != 1 || lk.EgressCidrs[0] != "192.168.1.0/24" {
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

func TestDuplicateEgressAcrossNetworks(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cliA, _ := newTestClient(t, env)
	cliB, _ := newTestClient(t, env)
	ctx := context.Background()

	respA, err := cliA.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), EgressCIDRs: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cliB.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-b"), EgressCIDRs: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatal(err) // 同一出口网段可出现在不同网络的网关上
	}
	if respA.Config.EgressCidrs[0] != "192.168.1.0/24" {
		t.Fatalf("egress = %+v", respA.Config.EgressCidrs)
	}

	// 同一网络内多网关也可以声明相同出口（由中心 ProxyACL 决定可达目标）。
	cliC, _ := newTestClient(t, env)
	if _, err := cliC.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), EgressCIDRs: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatalf("same-network duplicate egress: %v", err)
	}
}

func TestReRegisterKeepsEgress(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	egress := []string{"192.168.1.0/24", "192.168.2.0/24"}

	first, err := cli.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), EgressCIDRs: egress})
	if err != nil {
		t.Fatal(err)
	}
	// 重注册免 token（中心凭 known_peers 识别身份与归属）。
	second, err := cli.Register(ctx, regclient.Params{EgressCIDRs: egress})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Config.EgressCidrs) != 2 || len(second.Config.EgressCidrs) != 2 {
		t.Fatalf("egress = %v / %v", first.Config.EgressCidrs, second.Config.EgressCidrs)
	}
	if second.Revision <= first.Revision {
		t.Fatalf("revision must increase: %d -> %d", first.Revision, second.Revision)
	}
}

func TestEgressDriftKeepsCenterValue(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, cliNode := newTestClient(t, env)
	ctx := context.Background()

	if _, err := cli.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), EgressCIDRs: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatal(err)
	}
	second, err := cli.Register(ctx, regclient.Params{EgressCIDRs: []string{"192.168.9.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Config.EgressCidrs) != 1 || second.Config.EgressCidrs[0] != "192.168.1.0/24" {
		t.Fatalf("漂移应以中心为准: %v", second.Config.EgressCidrs)
	}
	node, err := env.store.GetNode(ctx, cliNode.Host.ID().String())
	if err != nil {
		t.Fatal(err)
	}
	if len(node.EgressCIDRs) != 1 || node.EgressCIDRs[0] != "192.168.1.0/24" {
		t.Fatalf("中心存储不应被漂移改写: %v", node.EgressCIDRs)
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
			PeerId:      []byte("not-the-connection-peer"),
			EgressCidrs: []string{"192.168.1.0/24"},
		},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "peer_mismatch" {
		t.Fatalf("err = %v, want peer_mismatch", err)
	}
}

func TestRegisterRejectsBadEgress(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	tok := env.mintToken(t, "net-a")

	cases := map[string][]string{
		"invalid cidr": {"192.168.1.1"},
		"duplicate":    {"192.168.1.0/24", "192.168.1.0/24"},
		"empty":        {},
	}
	for name, egress := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := cli.Register(ctx, regclient.Params{EnrollToken: tok, EgressCIDRs: egress})
			var regErr *regclient.RegistryError
			if !errors.As(err, &regErr) || regErr.Code != "bad_request" {
				t.Fatalf("err = %v, want code bad_request", err)
			}
		})
	}
}

func TestRegisterAndListRelays(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, node := newTestClient(t, env)
	ctx := context.Background()

	if err := env.store.UpdateRelayConfig(ctx, store.RelayConfig{
		Region: "test", MaxReservations: 7, CircuitDurationSec: 60, CircuitDataBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}

	publicAddr := "/ip4/198.51.100.10/udp/4002/quic-v1"
	rc, err := cli.RegisterRelay(ctx, []string{
		publicAddr,
		"/ip4/127.0.0.1/udp/4002/quic-v1",
	})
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
	if peer.ID(r.PeerId) != node.Host.ID() || r.Region != "test" || r.MaxReservations != 7 || len(r.Addrs) != 1 {
		t.Fatalf("relay = %+v（loopback 地址应被过滤）", r)
	}
	if r.Addrs[0] != publicAddr {
		t.Fatalf("relay addrs = %v, want only %s", r.Addrs, publicAddr)
	}

	_, err = cli.RegisterRelay(ctx, []string{"/ip4/127.0.0.1/udp/4002/quic-v1"})
	var loopErr *regclient.RegistryError
	if !errors.As(err, &loopErr) || loopErr.Code != "bad_request" {
		t.Fatalf("register relay with loopback-only addrs: err = %v, want bad_request", err)
	}

	_, err = cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_RegisterRelay{
		RegisterRelay: &protocol.RegisterRelayReq{PeerId: []byte("not-the-connection-peer")},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "peer_mismatch" {
		t.Fatalf("register relay with wrong peer: err = %v, want peer_mismatch", err)
	}
}

func TestRelayLeaseSweep(t *testing.T) {
	env := newTestEnv(t, 200*time.Millisecond)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	if _, err := cli.RegisterRelay(ctx, []string{"/ip4/198.51.100.11/udp/4002/quic-v1"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		relays, err := env.store.ListRelays(ctx)
		return err == nil && len(relays) == 0
	}, "relay should expire after lease TTL")
}

// TestNodeConfigDelivery 覆盖网络默认 ⊕ 节点覆盖合成下发。
func TestNodeConfigDelivery(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, cliNode := newTestClient(t, env)
	ctx := context.Background()

	resp, err := cli.Register(ctx, regclient.Params{
		EnrollToken: env.mintToken(t, "net-a"),
		EgressCIDRs: []string{"192.168.1.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := resp.Config
	if cfg == nil {
		t.Fatal("RegisterResp 应携带完整 NodeConfig")
	}
	if cfg.RenewIntervalSec != 20 || cfg.Proxy == nil || cfg.Proxy.MaxStreams != 256 || !cfg.Proxy.UdpEnabled {
		t.Fatalf("系统默认配置 = %+v proxy=%+v", cfg, cfg.GetProxy())
	}
	if len(cfg.EgressCidrs) != 1 || cfg.EgressCidrs[0] != "192.168.1.0/24" || cfg.Network != "net-a" {
		t.Fatalf("config 出口/归属 = %+v", cfg)
	}

	netA := env.network(t, "net-a")
	nc := store.SystemDefaultConfig()
	nc.RenewIntervalSec = 5
	nc.ProxyMaxStreams = 128
	if _, err := env.store.UpdateNetworkConfig(ctx, netA.UID, nc); err != nil {
		t.Fatal(err)
	}
	resp2, err := cli.Register(ctx, regclient.Params{EgressCIDRs: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Config.RenewIntervalSec != 5 || resp2.Config.Proxy.MaxStreams != 128 {
		t.Fatalf("网络默认配置未生效: %+v", resp2.Config)
	}
	if resp2.Config.ConfigRevision == 0 {
		t.Fatal("config_revision 应随配置变更递增")
	}

	idle := uint32(45)
	ov := store.NodeConfigOverride{ProxyIdleTimeoutSec: &idle, EgressCIDRs: []string{"192.168.9.0/24"}}
	if _, err := env.store.PutNodeConfig(ctx, cliNode.Host.ID().String(), netA.UID, ov); err != nil {
		t.Fatal(err)
	}
	resp3, err := cli.Register(ctx, regclient.Params{EgressCIDRs: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	c3 := resp3.Config
	if c3.Proxy.IdleTimeoutSec != 45 || c3.RenewIntervalSec != 5 {
		t.Fatalf("节点覆盖合成错误: %+v", c3)
	}
	if len(c3.EgressCidrs) != 1 || c3.EgressCidrs[0] != "192.168.9.0/24" {
		t.Fatalf("override 出口应成为权威: %+v", c3)
	}

	syncResp, err := cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	sc := syncResp.GetSync().Config
	if sc == nil || sc.Proxy.IdleTimeoutSec != 45 || sc.ConfigRevision != c3.ConfigRevision {
		t.Fatalf("Sync 配置 = %+v，want 与注册一致", sc)
	}
}

func TestSyncDeliversProxyACL(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()

	resp, err := cli.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), EgressCIDRs: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.ProxyAcl) != 0 {
		t.Fatalf("expected no proxy acl initially, got %d", len(resp.ProxyAcl))
	}

	netA := env.network(t, "net-a")
	rule, _, err := env.store.PutProxyACL(ctx, proxyacl.Rule{
		NetworkUID: netA.UID, DestCIDR: "192.168.1.5/24", Protocol: proxyacl.ProtocolTCP,
		Ports: "8080", Enabled: true,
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
	if sr == nil || len(sr.ProxyAcl) != 1 {
		t.Fatalf("sync resp = %+v", syncResp)
	}
	if sr.ProxyAcl[0].Id != rule.ID || sr.ProxyAcl[0].DestCidr != "192.168.1.0/24" ||
		sr.ProxyAcl[0].Protocol != "tcp" || sr.ProxyAcl[0].Ports != "8080" || !sr.ProxyAcl[0].Enabled {
		t.Fatalf("proxy acl rule = %+v", sr.ProxyAcl[0])
	}
	if sr.CenterPublicKey == nil || sr.DeviceRevocations == nil {
		t.Fatalf("sync proxy metadata missing: %+v", sr)
	}
	if sr.Revision <= resp.Revision {
		t.Fatalf("sync revision %d should exceed register revision %d", sr.Revision, resp.Revision)
	}

	resp2, err := cli.Register(ctx, regclient.Params{EgressCIDRs: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp2.ProxyAcl) != 1 {
		t.Fatalf("re-register proxy acl = %d", len(resp2.ProxyAcl))
	}
}

func TestSyncDeviceRevocations(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()

	resp, err := cli.Register(ctx, regclient.Params{EnrollToken: env.mintToken(t, "net-a"), EgressCIDRs: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.DeviceRevocations == nil || resp.DeviceRevocations.Epoch != 0 {
		t.Fatalf("initial revocations = %+v", resp.DeviceRevocations)
	}
	device, err := env.store.CreateClientDevice(ctx, store.ClientDevice{UserID: env.ownerID, PeerID: "device-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.RevokeClientDevice(ctx, device.ID); err != nil {
		t.Fatal(err)
	}
	syncResp, err := cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	rev := syncResp.GetSync().DeviceRevocations
	if rev == nil || rev.Epoch != 1 || len(rev.DeviceIds) != 1 || rev.DeviceIds[0] != device.ID {
		t.Fatalf("revocations = %+v", rev)
	}
}

func TestRegisterUnknownNetwork(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()

	plain := "tp-enr-ghost"
	sum := sha256.Sum256([]byte(plain))
	if err := env.store.CreateToken(ctx, store.Token{
		ID: "tok-ghost", NetworkUID: 999999, ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, sum[:]); err != nil {
		t.Fatal(err)
	}
	_, err := cli.Register(ctx, regclient.Params{EnrollToken: plain, EgressCIDRs: []string{"192.168.1.0/24"}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "network_not_found" {
		t.Fatalf("err = %v, want network_not_found", err)
	}
}

// TestEnrollmentRequiredAndTokenLifecycle 覆盖准入：无 token 一律拒绝；无效/
// 过期/耗尽分类拒绝；吊销后再入网被拒；重注册免 token。
func TestEnrollmentRequiredAndTokenLifecycle(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	ctx := context.Background()
	var regErr *regclient.RegistryError

	cli, _ := newTestClient(t, env)
	_, err := cli.Register(ctx, regclient.Params{EgressCIDRs: []string{"192.168.1.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "not_enrolled" {
		t.Fatalf("err = %v, want not_enrolled", err)
	}

	_, err = cli.Register(ctx, regclient.Params{EnrollToken: "tp-enr-nope", EgressCIDRs: []string{"192.168.1.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "token_invalid" {
		t.Fatalf("err = %v, want token_invalid", err)
	}

	env.ensureNetwork(t, "net-x")
	expired := env.mintTokenFor(t, "net-x", 1, -time.Minute)
	_, err = cli.Register(ctx, regclient.Params{EnrollToken: expired, EgressCIDRs: []string{"192.168.1.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "token_expired" {
		t.Fatalf("err = %v, want token_expired", err)
	}

	once := env.mintTokenFor(t, "net-x", 1, time.Hour)
	cli2, cli2Node := newTestClient(t, env)
	resp, err := cli2.Register(ctx, regclient.Params{EnrollToken: once, EgressCIDRs: []string{"192.168.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Network != "net-x" {
		t.Fatalf("network = %q, want net-x", resp.Network)
	}

	if _, err := cli2.Register(ctx, regclient.Params{EgressCIDRs: []string{"192.168.2.0/24"}}); err != nil {
		t.Fatalf("tokenless re-register: %v", err)
	}

	peerID := cli2Node.Host.ID().String()
	if err := env.store.DeleteKnownPeer(ctx, peerID); err != nil {
		t.Fatal(err)
	}
	if err := env.store.DeleteNode(ctx, peerID); err != nil {
		t.Fatal(err)
	}
	_, err = cli2.Register(ctx, regclient.Params{EnrollToken: once, EgressCIDRs: []string{"192.168.2.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "token_exhausted" {
		t.Fatalf("err = %v, want token_exhausted", err)
	}
	_, err = cli2.Register(ctx, regclient.Params{EgressCIDRs: []string{"192.168.2.0/24"}})
	if !errors.As(err, &regErr) || regErr.Code != "not_enrolled" {
		t.Fatalf("err = %v, want not_enrolled", err)
	}
	fresh := env.mintTokenFor(t, "net-x", 1, time.Hour)
	if _, err := cli2.Register(ctx, regclient.Params{EnrollToken: fresh, EgressCIDRs: []string{"192.168.2.0/24"}}); err != nil {
		t.Fatalf("re-enroll with fresh token: %v", err)
	}
}

// TestNetworkIsolation 验证单租户下网络之间不可发现、不可路由：
// 跨网 lookup 与不存在同一响应；Sync/Register 只返回本网络的出口、配置与 ACL。
func TestNetworkIsolation(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	ctx := context.Background()
	tokA := env.mintToken(t, "net-a")
	tokB := env.mintToken(t, "net-b")

	cliA1, nodeA1 := newTestClient(t, env)
	cliA2, _ := newTestClient(t, env)
	cliB1, nodeB1 := newTestClient(t, env)

	if _, err := cliA1.Register(ctx, regclient.Params{EnrollToken: tokA, EgressCIDRs: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatal(err)
	}
	respA2, err := cliA2.Register(ctx, regclient.Params{EnrollToken: tokA, EgressCIDRs: []string{"192.168.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	respB1, err := cliB1.Register(ctx, regclient.Params{EnrollToken: tokB, EgressCIDRs: []string{"192.168.3.0/24"}})
	if err != nil {
		t.Fatal(err)
	}

	if respA2.Config.EgressCidrs[0] != "192.168.2.0/24" {
		t.Fatalf("A2 egress = %v", respA2.Config.EgressCidrs)
	}
	if respB1.Config.EgressCidrs[0] != "192.168.3.0/24" || respB1.Network != "net-b" {
		t.Fatalf("B1 egress/network = %v / %q", respB1.Config.EgressCidrs, respB1.Network)
	}

	// 跨网 lookup 与"不存在"同响应（不可探测）。
	_, err = cliA1.Call(ctx, &protocol.Request{Kind: &protocol.Request_LookupPeer{
		LookupPeer: &protocol.LookupPeerReq{PeerId: []byte(nodeB1.Host.ID())},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "not_found" {
		t.Fatalf("cross-network lookup err = %v, want not_found", err)
	}
	// 同网 lookup 正常。
	if _, err := cliA1.Call(ctx, &protocol.Request{Kind: &protocol.Request_LookupPeer{
		LookupPeer: &protocol.LookupPeerReq{PeerId: []byte(nodeA1.Host.ID())},
	}}); err != nil {
		t.Fatalf("same-network lookup: %v", err)
	}

	// 代理 ACL 按网下发：net-b 的规则不会出现在 net-a 的同步里，反之亦然。
	netA := env.network(t, "net-a")
	netB := env.network(t, "net-b")
	if _, _, err := env.store.PutProxyACL(ctx, proxyacl.Rule{NetworkUID: netB.UID, DestCIDR: "10.1.0.0/16", Protocol: proxyacl.ProtocolTCP, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.store.PutProxyACL(ctx, proxyacl.Rule{NetworkUID: netA.UID, DestCIDR: "10.2.0.0/16", Protocol: proxyacl.ProtocolUDP, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	syncA, err := cliA1.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	aclA := syncA.GetSync().ProxyAcl
	if len(aclA) != 1 || aclA[0].DestCidr != "10.2.0.0/16" || aclA[0].Protocol != "udp" {
		t.Fatalf("net-a sync proxy acl = %+v", aclA)
	}
	syncB, err := cliB1.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	aclB := syncB.GetSync().ProxyAcl
	if len(aclB) != 1 || aclB[0].DestCidr != "10.1.0.0/16" || aclB[0].Protocol != "tcp" {
		t.Fatalf("net-b sync proxy acl = %+v", aclB)
	}
}

func TestReportProxyAudit(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	netA := env.network(t, "net-a")
	if _, err := cli.Register(ctx, regclient.Params{
		EnrollToken: env.mintToken(t, "net-a"),
		EgressCIDRs: []string{"192.168.1.0/24"},
	}); err != nil {
		t.Fatal(err)
	}

	events := []*protocol.ProxyAuditEvent{
		{
			Action: "proxy.connect", UserId: env.ownerID, DeviceId: 99,
			NetworkUid: netA.UID, Protocol: "tcp", Target: "192.168.1.10:443",
			Result: "allowed", Via: "direct",
		},
		{
			Action: "proxy.close", UserId: env.ownerID, DeviceId: 99,
			NetworkUid: netA.UID, Protocol: "tcp", Target: "192.168.1.10:443",
			BytesUp: 123, BytesDown: 456, DurationMs: 789, Result: "closed", Via: "direct",
		},
	}
	if err := cli.ReportProxyAudit(ctx, events); err != nil {
		t.Fatalf("report audit: %v", err)
	}
	if _, err := env.store.ProcessAuditOutbox(ctx, 10); err != nil {
		t.Fatal(err)
	}
	got, err := env.store.ListAudit(ctx, store.AuditFilter{Action: "proxy.close", Limit: 10})
	if err != nil || len(got) != 1 {
		t.Fatalf("audit list = %+v, %v", got, err)
	}
	ev := got[0]
	if ev.Actor != "test-owner" || ev.ActorUserID != env.ownerID || ev.Method != "libp2p" {
		t.Fatalf("audit actor = %+v", ev)
	}
	if fmt.Sprint(ev.Detail["device_id"]) != "99" || fmt.Sprint(ev.Detail["bytes_down"]) != "456" ||
		fmt.Sprint(ev.Detail["network_uid"]) != fmt.Sprint(netA.UID) {
		t.Fatalf("audit detail = %+v", ev.Detail)
	}

	// 伪造其他网络的事件必须被拒绝。
	err = cli.ReportProxyAudit(ctx, []*protocol.ProxyAuditEvent{{
		Action: "proxy.connect", NetworkUid: netA.UID + 1, Protocol: "tcp",
		Target: "192.168.1.10:443", Result: "allowed",
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "bad_request" {
		t.Fatalf("cross-network audit err = %v, want bad_request", err)
	}
}
