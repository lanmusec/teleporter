package server

import (
	"context"
	"errors"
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
	srv, err := New(Options{
		Host:       node.Host,
		Store:      st,
		Pool:       pool,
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

	return &testEnv{srvNode: node, store: st}
}

func (e *testEnv) endpoint() string {
	return e.srvNode.Host.Addrs()[0].String() + "/p2p/" + e.srvNode.Host.ID().String()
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
		ReachableSubnets: []string{"192.168.1.0/24"},
		Version:          "test",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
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

	if err := env.store.CreateNetwork(ctx, store.Network{ID: "net-b"}); err != nil {
		t.Fatal(err)
	}

	respA, err := cliA.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	respB, err := cliB.Register(ctx, regclient.Params{Network: "net-b", ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err) // 跨组网相同真实网段是核心场景，必须允许
	}
	if respA.Vnets[0].VnetCidr == respB.Vnets[0].VnetCidr {
		t.Fatalf("duplicate real subnets must map to distinct vnets: %s == %s",
			respA.Vnets[0].VnetCidr, respB.Vnets[0].VnetCidr)
	}
	if len(respB.Routes) != 1 {
		t.Fatalf("routes = %d, want 1（组网隔离：B 不应看到 A 的路由）", len(respB.Routes))
	}

	// 同组网内重复真实网段被拒绝
	cliC, _ := newTestClient(t, env)
	if _, err := cliC.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}}); err == nil {
		t.Fatal("同组网内重叠真实网段必须被拒绝")
	}
}

func TestReRegisterKeepsVnet(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()
	params := regclient.Params{ReachableSubnets: []string{"192.168.1.0/24", "192.168.2.0/24"}}

	first, err := cli.Register(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	second, err := cli.Register(ctx, params)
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
			_, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{tc.subnet}})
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

	if err := cli.RegisterRelay(ctx, regclient.RelayParams{Region: "test", MaxReservations: 7}); err != nil {
		t.Fatalf("register relay: %v", err)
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
		t.Fatalf("relay = %+v", r)
	}

	_, err = cli.Call(ctx, &protocol.Request{Kind: &protocol.Request_RegisterRelay{
		RegisterRelay: &protocol.RegisterRelayReq{PeerId: []byte("not-the-connection-peer")},
	}})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "peer_mismatch" {
		t.Fatalf("register relay with wrong peer: err = %v, want peer_mismatch", err)
	}
}

func TestSyncDeliversACL(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	cli, _ := newTestClient(t, env)
	ctx := context.Background()

	resp, err := cli.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Acl) != 0 {
		t.Fatalf("expected no acl initially, got %d", len(resp.Acl))
	}

	rule, _, err := env.store.PutACL(ctx, acl.Rule{
		Network: "default", SourceVNet: "10.240.0.0/24", DestVNet: "10.240.1.0/24", Protocol: "tcp", Ports: "8080",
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

	// 重新注册也应携带最新 ACL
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
	_, err := cli.Register(context.Background(), regclient.Params{
		Network: "ghost", ReachableSubnets: []string{"192.168.1.0/24"},
	})
	var regErr *regclient.RegistryError
	if !errors.As(err, &regErr) || regErr.Code != "network_not_found" {
		t.Fatalf("err = %v, want network_not_found", err)
	}
}

func TestNetworkIsolation(t *testing.T) {
	env := newTestEnv(t, time.Minute)
	ctx := context.Background()
	if err := env.store.CreateNetwork(ctx, store.Network{ID: "net-b"}); err != nil {
		t.Fatal(err)
	}

	cliA1, nodeA1 := newTestClient(t, env)
	cliA2, _ := newTestClient(t, env)
	cliB1, nodeB1 := newTestClient(t, env)

	if _, err := cliA1.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.1.0/24"}}); err != nil {
		t.Fatal(err)
	}
	respA2, err := cliA2.Register(ctx, regclient.Params{ReachableSubnets: []string{"192.168.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	respB1, err := cliB1.Register(ctx, regclient.Params{Network: "net-b", ReachableSubnets: []string{"192.168.3.0/24"}})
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

	// ACL 按网下发：net-b 的规则不会出现在 default 的同步里，反之亦然
	if _, _, err := env.store.PutACL(ctx, acl.Rule{Network: "net-b", SourceVNet: "*", DestVNet: "*", Protocol: "any"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.store.PutACL(ctx, acl.Rule{Network: "default", SourceVNet: "*", DestVNet: "*", Protocol: "icmp"}); err != nil {
		t.Fatal(err)
	}
	syncA, err := cliA1.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(syncA.GetSync().Acl); n != 1 || syncA.GetSync().Acl[0].Protocol != "icmp" {
		t.Fatalf("default sync acl = %+v, want 仅本网 icmp 规则", syncA.GetSync().Acl)
	}
	syncB, err := cliB1.Call(ctx, &protocol.Request{Kind: &protocol.Request_Sync{Sync: &protocol.SyncReq{}}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(syncB.GetSync().Acl); n != 1 || syncB.GetSync().Acl[0].Protocol != "any" {
		t.Fatalf("net-b sync acl = %+v, want 仅本网 any 规则", syncB.GetSync().Acl)
	}
}
