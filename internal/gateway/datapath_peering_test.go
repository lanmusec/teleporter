package gateway

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/internal/protocol"
	"github.com/lanmusec/teleporter/internal/regclient"
)

// T4-B1 数据面单元测试：控制面把 active 直连 peer 网络的路由/ACL 合并进
// RegisterResp/SyncResp（字段不变），网关须正确最长前缀选路、反伪源、
// 只对本网 DNAT，并在撤销后立即移除 peer 路由/ACL。

var (
	peeringSelf = peer.ID("gw-a1") // 本网关（网络 A）
	peeringA2   = peer.ID("gw-a2") // 同网络另一网关
	peeringB1   = peer.ID("gw-b1") // active peer 网络 B
	peeringC1   = peer.ID("gw-c1") // 非 peer 网络 C（不下发）
)

const (
	ownVnet = "10.240.0.0/24"  // A1: 192.168.1.0/24
	a2Vnet  = "10.240.1.0/24"  // A2: 192.168.2.0/24
	bVnet   = "10.240.16.0/24" // B1: 192.168.3.0/24
	cVnet   = "10.240.32.0/24" // C1: 非 peer
)

// mergedPeerState 模拟网关 A1 收到的合并视图：本网全部路由 + active peer
// 网络 B 的路由；非 peer 网络 C 不出现（非传递）。
func mergedPeerState(rules ...*protocol.AclRule) *regclient.State {
	return &regclient.State{
		Vnets: []*protocol.VnetAssignment{
			{RealSubnet: "192.168.1.0/24", VnetCidr: ownVnet, GatewayVip: "10.240.0.1"},
		},
		Routes: []*protocol.Route{
			{VnetCidr: ownVnet, Subnet: "192.168.1.0/24", PeerId: []byte(peeringSelf)},
			{VnetCidr: a2Vnet, Subnet: "192.168.2.0/24", PeerId: []byte(peeringA2)},
			{VnetCidr: bVnet, Subnet: "192.168.3.0/24", PeerId: []byte(peeringB1)},
		},
		ACL: rules,
	}
}

func newPeerDatapath(t *testing.T, st *regclient.State) (*Datapath, *fakeIO, *fakeSender) {
	t.Helper()
	table, err := buildRouteTable(peeringSelf, st)
	if err != nil {
		t.Fatal(err)
	}
	fio := &fakeIO{}
	sender := &fakeSender{}
	return newDatapath(testLog(), fio, table, sender, 1310), fio, sender
}

func TestRouteTableMergedPeerRoutes(t *testing.T) {
	rt, err := buildRouteTable(peeringSelf, mergedPeerState())
	if err != nil {
		t.Fatal(err)
	}

	// 本网另一网关与 peer 网络网关均按最长前缀选中。
	if pid, ok := rt.matchPeer(net.ParseIP("10.240.1.50")); !ok || pid != peeringA2 {
		t.Fatalf("own-network route: %v %v", pid, ok)
	}
	if pid, ok := rt.matchPeer(net.ParseIP("10.240.16.50")); !ok || pid != peeringB1 {
		t.Fatalf("peer-network route: %v %v", pid, ok)
	}
	// 非 peer（未下发）与自身虚拟段不作为隧道目标。
	if _, ok := rt.matchPeer(net.ParseIP("10.240.32.5")); ok {
		t.Fatal("non-peer network must not have a route")
	}
	if _, ok := rt.matchPeer(net.ParseIP("10.240.0.5")); ok {
		t.Fatal("own vnet must not be tunneled")
	}

	// 翻译只针对本网关真实网段：peer 真实/虚拟段不得 SNAT/DNAT。
	if got, ok := rt.toVnet(net.ParseIP("192.168.1.10")); !ok || got.String() != "10.240.0.10" {
		t.Fatalf("toVnet(own) = %v %v", got, ok)
	}
	if _, ok := rt.toVnet(net.ParseIP("192.168.3.10")); ok {
		t.Fatal("peer real subnet must not be translated by this gateway")
	}
	if got, ok := rt.toReal(net.ParseIP("10.240.0.10")); !ok || got.String() != "192.168.1.10" {
		t.Fatalf("toReal(own) = %v %v", got, ok)
	}
	if _, ok := rt.toReal(net.ParseIP("10.240.16.10")); ok {
		t.Fatal("peer vnet must not be DNAT'd into local LAN")
	}

	// 反伪源：只接受发送网关名下的已下发虚拟段。
	if !rt.srcBelongsToPeer(peeringB1, net.ParseIP("10.240.16.50")) {
		t.Fatal("peer-network source should be accepted")
	}
	if rt.srcBelongsToPeer(peeringB1, net.ParseIP("10.240.0.50")) {
		t.Fatal("own-vnet source from peer must be rejected")
	}
	if rt.srcBelongsToPeer(peeringB1, net.ParseIP("10.240.1.50")) {
		t.Fatal("another gateway's vnet source must be rejected")
	}
	if rt.srcBelongsToPeer(peeringC1, net.ParseIP("10.240.16.50")) {
		t.Fatal("non-peer sender must be rejected even with a valid peer vnet source")
	}
	if rt.srcBelongsToPeer(peeringB1, net.ParseIP("10.240.32.5")) {
		t.Fatal("unknown/non-peer vnet source must be rejected")
	}
}

// TestRouteTableLongestPrefix 构造嵌套前缀，验证最长前缀优先。
func TestRouteTableLongestPrefix(t *testing.T) {
	mustCIDR := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	rt := &routeTable{peer: []routeEntry{
		{vnetPrefix: mustCIDR("10.240.16.0/23"), peer: peeringB1},
		{vnetPrefix: mustCIDR("10.240.16.0/24"), peer: peeringC1},
	}}
	if pid, ok := rt.matchPeer(net.ParseIP("10.240.16.50")); !ok || pid != peeringC1 {
		t.Fatalf("most specific /24 expected, got %s %v", pid, ok)
	}
	if pid, ok := rt.matchPeer(net.ParseIP("10.240.17.50")); !ok || pid != peeringB1 {
		t.Fatalf("fallback /23 expected, got %s %v", pid, ok)
	}
}

func TestDatapathPeerRouteTranslation(t *testing.T) {
	d, fio, sender := newPeerDatapath(t, mergedPeerState())

	// LAN 设备 → peer 虚拟地址：SNAT 源为本网虚拟段，发往 peer 网关。
	d.handleFromLAN(context.Background(),
		buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.16.50"), 40000, 53, []byte("x")))
	sent := sender.last(peeringB1)
	if sent == nil {
		t.Fatal("peer route packet must be sent to peer gateway")
	}
	h, err := parseIPv4(sent)
	if err != nil {
		t.Fatal(err)
	}
	if net.IP(h.src[:]).String() != "10.240.0.10" || net.IP(h.dst[:]).String() != "10.240.16.50" {
		t.Fatalf("translated %s -> %s", h.src, h.dst)
	}

	// peer 网关 → 本网设备：仅把目的 DNAT 回本网真实地址。
	d.handleFromTunnel(peeringB1,
		buildIPv4UDP(t, net.ParseIP("10.240.16.50"), net.ParseIP("10.240.0.10"), 53, 40000, []byte("y")))
	out := fio.lastWrite()
	if out == nil {
		t.Fatal("peer return packet must reach tun")
	}
	h, err = parseIPv4(out)
	if err != nil {
		t.Fatal(err)
	}
	if net.IP(h.src[:]).String() != "10.240.16.50" || net.IP(h.dst[:]).String() != "192.168.1.10" {
		t.Fatalf("translated %s -> %s", h.src, h.dst)
	}
}

func TestDatapathPeerSpoofRejected(t *testing.T) {
	cases := []struct {
		name string
		from peer.ID
		src  string
		dst  string
	}{
		{"unknown src", peeringB1, "10.240.32.9", "10.240.0.10"},
		{"own vnet src from peer", peeringB1, "10.240.0.50", "10.240.0.10"},
		{"other gateway vnet src", peeringB1, "10.240.1.50", "10.240.0.10"},
		{"non-peer sender", peeringC1, "10.240.16.50", "10.240.0.10"},
		{"peer dst not own real subnet", peeringB1, "10.240.16.50", "10.240.16.99"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, fio, _ := newPeerDatapath(t, mergedPeerState())
			d.handleFromTunnel(tc.from,
				buildIPv4UDP(t, net.ParseIP(tc.src), net.ParseIP(tc.dst), 53, 40000, []byte("s")))
			if fio.lastWrite() != nil {
				t.Fatal("packet must be dropped")
			}
			if d.stats.dropTunnel.Load() != 1 {
				t.Fatalf("dropTunnel = %d, want 1", d.stats.dropTunnel.Load())
			}
		})
	}
}

// TestDatapathMergedPeerACL 验证 peer ACL 默认拒绝、按方向分别放行。
func TestDatapathMergedPeerACL(t *testing.T) {
	// 默认拒绝：合并视图无规则时双向都不可达。
	empty := mergedPeerState()
	eng, err := buildACL(empty)
	if err != nil {
		t.Fatal(err)
	}
	d, fio, sender := newPeerDatapath(t, empty)
	d.setACL(eng)

	d.handleFromLAN(context.Background(),
		buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.16.50"), 40000, 53, []byte("x")))
	if sender.last(peeringB1) != nil {
		t.Fatal("default deny must drop A->B")
	}
	d.handleFromTunnel(peeringB1,
		buildIPv4UDP(t, net.ParseIP("10.240.16.60"), net.ParseIP("10.240.0.10"), 53, 40000, []byte("y")))
	if fio.lastWrite() != nil {
		t.Fatal("default deny must drop B->A")
	}
	if d.stats.dropACL.Load() != 2 {
		t.Fatalf("dropACL = %d, want 2", d.stats.dropACL.Load())
	}

	// 只放行 A->B：B 主动发起的 B->A 新流仍被拒绝（双向分别授权）。
	oneWay := mergedPeerState(&protocol.AclRule{
		Id: 1, SourceVnet: ownVnet, DestVnet: bVnet, Protocol: "tcp", Ports: "8080",
	})
	eng, err = buildACL(oneWay)
	if err != nil {
		t.Fatal(err)
	}
	d2, fio2, sender2 := newPeerDatapath(t, oneWay)
	d2.setACL(eng)
	d2.handleFromLAN(context.Background(),
		mkTCPWithPorts(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.16.50"), 40000, 8080, 0x02))
	if sender2.last(peeringB1) == nil {
		t.Fatal("A->B tcp/8080 should be allowed")
	}
	bToA := mkTCPWithPorts(t, net.ParseIP("10.240.16.60"), net.ParseIP("10.240.0.10"), 40001, 8080, 0x02)
	d2.handleFromTunnel(peeringB1, bToA)
	if fio2.lastWrite() != nil {
		t.Fatal("B->A needs its own rule")
	}

	// 合并 peer 网络 B 下发的 B->A 规则后双向放行。
	twoWay := mergedPeerState(
		&protocol.AclRule{Id: 1, SourceVnet: ownVnet, DestVnet: bVnet, Protocol: "tcp", Ports: "8080"},
		&protocol.AclRule{Id: 2, SourceVnet: bVnet, DestVnet: ownVnet, Protocol: "tcp", Ports: "8080"},
	)
	eng, err = buildACL(twoWay)
	if err != nil {
		t.Fatal(err)
	}
	d2.setACL(eng)
	d2.handleFromTunnel(peeringB1, bToA)
	if fio2.lastWrite() == nil {
		t.Fatal("B->A tcp/8080 should be allowed with peer rule")
	}
}

// TestDatapathExpandedWildcardACL 验证注册中心按网络展开后的 ACL 语义：
// peer 网络的通配规则只覆盖 peer 自身 vnet（不授权 A->B）；显式跨网规则
// 才放行；本网通配规则仍覆盖本网内部（含其它网关 vnet）。
func TestDatapathExpandedWildcardACL(t *testing.T) {
	ctx := context.Background()

	// peer B 的 "* -> *" 被展开为 B->B：A 网关合并后仍不得向 B 发送。
	peerWildcard := mergedPeerState(&protocol.AclRule{
		Id: 10, SourceVnet: bVnet, DestVnet: bVnet, Protocol: "any",
	})
	eng, err := buildACL(peerWildcard)
	if err != nil {
		t.Fatal(err)
	}
	d, fio, sender := newPeerDatapath(t, peerWildcard)
	d.setACL(eng)
	d.handleFromLAN(ctx,
		buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.16.50"), 40000, 53, []byte("x")))
	if sender.last(peeringB1) != nil {
		t.Fatal("peer wildcard must not authorize A->B")
	}
	if d.stats.dropACL.Load() != 1 {
		t.Fatalf("dropACL = %d, want 1", d.stats.dropACL.Load())
	}
	d.handleFromTunnel(peeringB1,
		buildIPv4UDP(t, net.ParseIP("10.240.16.50"), net.ParseIP("10.240.0.10"), 53, 40000, []byte("y")))
	if fio.lastWrite() != nil {
		t.Fatal("peer wildcard must not authorize B->A")
	}

	// 显式跨网规则（A vnet -> B vnet）放行 A->B。
	explicit := mergedPeerState(&protocol.AclRule{
		Id: 11, SourceVnet: ownVnet, DestVnet: bVnet, Protocol: "any",
	})
	eng, err = buildACL(explicit)
	if err != nil {
		t.Fatal(err)
	}
	d2, _, sender2 := newPeerDatapath(t, explicit)
	d2.setACL(eng)
	d2.handleFromLAN(ctx,
		buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.16.50"), 40000, 53, []byte("x")))
	if sender2.last(peeringB1) == nil {
		t.Fatal("explicit cross-network rule must authorize A->B")
	}

	// 本网 "* -> *" 展开为 A1/A2 两 vnet 的笛卡尔积：A1 -> A2 仍放行。
	ownWildcard := mergedPeerState(
		&protocol.AclRule{Id: 12, SourceVnet: ownVnet, DestVnet: ownVnet, Protocol: "any"},
		&protocol.AclRule{Id: 12, SourceVnet: ownVnet, DestVnet: a2Vnet, Protocol: "any"},
		&protocol.AclRule{Id: 12, SourceVnet: a2Vnet, DestVnet: ownVnet, Protocol: "any"},
		&protocol.AclRule{Id: 12, SourceVnet: a2Vnet, DestVnet: a2Vnet, Protocol: "any"},
	)
	eng, err = buildACL(ownWildcard)
	if err != nil {
		t.Fatal(err)
	}
	d3, _, sender3 := newPeerDatapath(t, ownWildcard)
	d3.setACL(eng)
	d3.handleFromLAN(ctx,
		buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.1.50"), 40000, 53, []byte("x")))
	if sender3.last(peeringA2) == nil {
		t.Fatal("own expanded wildcard must authorize A1->A2 intra-network")
	}
}

type fakeRouteInstaller struct {
	installed map[string]bool
	added     []string
	removed   []string
}

func (f *fakeRouteInstaller) AddRoute(_ context.Context, cidr string) error {
	f.installed[cidr] = true
	f.added = append(f.added, cidr)
	return nil
}

func (f *fakeRouteInstaller) RemoveRoute(_ context.Context, cidr string) error {
	delete(f.installed, cidr)
	f.removed = append(f.removed, cidr)
	return nil
}

// TestSyncPeerRoutesRemovesRevokedPeering 验证 Sync 撤销 peering 后立即移除
// 内核 peer 路由，数据面同时拒绝该 peer 的出/入方向流量。
func TestSyncPeerRoutesRemovesRevokedPeering(t *testing.T) {
	ctx := context.Background()
	st := mergedPeerState()
	rt, err := buildRouteTable(peeringSelf, st)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRouteInstaller{installed: map[string]bool{}}
	installed := map[string]bool{}
	added, removed := syncPeerRoutes(ctx, f, installed, rt.peerRoutes(), testLog())
	if len(added) != 2 || len(removed) != 0 {
		t.Fatalf("initial sync added=%v removed=%v", added, removed)
	}
	if !installed[a2Vnet] || !installed[bVnet] || !f.installed[bVnet] {
		t.Fatalf("peer routes not installed: %v", installed)
	}

	// 撤销 B 路由（模拟 peering revoked 后 SyncResp 不再包含网络 B）。
	revoked := mergedPeerState()
	var kept []*protocol.Route
	for _, r := range revoked.Routes {
		if peer.ID(r.PeerId) != peeringB1 {
			kept = append(kept, r)
		}
	}
	revoked.Routes = kept
	rt2, err := buildRouteTable(peeringSelf, revoked)
	if err != nil {
		t.Fatal(err)
	}
	added, removed = syncPeerRoutes(ctx, f, installed, rt2.peerRoutes(), testLog())
	if len(added) != 0 || len(removed) != 1 || removed[0] != bVnet {
		t.Fatalf("revoke sync added=%v removed=%v", added, removed)
	}
	if installed[bVnet] || f.installed[bVnet] {
		t.Fatal("revoked peer route must be removed from kernel")
	}
	if _, ok := rt2.matchPeer(net.ParseIP("10.240.16.50")); ok {
		t.Fatal("table still routes revoked peer")
	}

	d, fio, sender := newPeerDatapath(t, st)
	d.setTable(rt2)
	eng, err := buildACL(revoked)
	if err != nil {
		t.Fatal(err)
	}
	d.setACL(eng)

	// 撤销后：本网 → 已撤销 peer 无路由；已撤销 peer → 本网反伪源拒绝。
	d.handleFromLAN(context.Background(),
		buildIPv4UDP(t, net.ParseIP("192.168.1.10"), net.ParseIP("10.240.16.50"), 40000, 53, []byte("x")))
	if sender.last(peeringB1) != nil || d.stats.dropLAN.Load() != 1 {
		t.Fatal("outbound to revoked peer must be dropped")
	}
	d.handleFromTunnel(peeringB1,
		buildIPv4UDP(t, net.ParseIP("10.240.16.50"), net.ParseIP("10.240.0.10"), 53, 40000, []byte("y")))
	if fio.lastWrite() != nil || d.stats.dropTunnel.Load() != 1 {
		t.Fatal("inbound from revoked peer must be dropped")
	}

	// 重新 peering 后路由可重新安装（installed 状态已清理）。
	added, removed = syncPeerRoutes(ctx, f, installed, rt.peerRoutes(), testLog())
	if len(added) != 1 || added[0] != bVnet || len(removed) != 0 {
		t.Fatalf("re-add sync added=%v removed=%v", added, removed)
	}
}

// TestStateCacheRetainsPeerState 记录降级语义：state_cache 保存最后已知的
// 本网 + active peer 路由/ACL，中心不可达/团队停用时数据面沿用该快照。
func TestStateCacheRetainsPeerState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st := mergedPeerState(&protocol.AclRule{
		Id: 9, SourceVnet: ownVnet, DestVnet: bVnet, Protocol: "icmp",
	})
	st.Revision = 77
	if err := saveStateCache(path, st); err != nil {
		t.Fatal(err)
	}
	got := loadStateCache(path)
	if got == nil {
		t.Fatal("state cache must load")
	}
	if got.Revision != 77 || len(got.Routes) != len(st.Routes) || len(got.ACL) != 1 {
		t.Fatalf("cache = rev %d routes %d acl %d", got.Revision, len(got.Routes), len(got.ACL))
	}
	rt, err := buildRouteTable(peeringSelf, got)
	if err != nil {
		t.Fatal(err)
	}
	if pid, ok := rt.matchPeer(net.ParseIP("10.240.16.50")); !ok || pid != peeringB1 {
		t.Fatalf("cached peer route lost: %s %v", pid, ok)
	}
}
