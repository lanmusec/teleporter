package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/njarr/overlink/internal/acl"
	"github.com/njarr/overlink/internal/p2p"
	"github.com/njarr/overlink/internal/protocol"
	"github.com/njarr/overlink/internal/regclient"
	"github.com/njarr/overlink/internal/vnet"
)

type packetIO interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
}

type tunnelSender interface {
	Send(ctx context.Context, to peer.ID, pkt []byte) error
}

// vnetMapping 是一个真实网段与其虚拟前缀的对应（同掩码，host 位保持）。
type vnetMapping struct {
	real *net.IPNet
	vnet *net.IPNet
}

type routeEntry struct {
	vnetPrefix *net.IPNet
	peer       peer.ID
}

type routeTable struct {
	own  []vnetMapping
	peer []routeEntry
}

func buildRouteTable(self peer.ID, st *regclient.State) (*routeTable, error) {
	rt := &routeTable{}
	for _, v := range st.Vnets {
		real, err := vnet.ParseSubnet(v.RealSubnet)
		if err != nil {
			return nil, fmt.Errorf("own real subnet: %w", err)
		}
		vn, err := vnet.ParseSubnet(v.VnetCidr)
		if err != nil {
			return nil, fmt.Errorf("own vnet: %w", err)
		}
		rt.own = append(rt.own, vnetMapping{real: real, vnet: vn})
	}
	for _, r := range st.Routes {
		pid := peer.ID(r.PeerId)
		if pid == self {
			continue
		}
		vn, err := vnet.ParseSubnet(r.VnetCidr)
		if err != nil {
			return nil, fmt.Errorf("route vnet %q: %w", r.VnetCidr, err)
		}
		rt.peer = append(rt.peer, routeEntry{vnetPrefix: vn, peer: pid})
	}
	return rt, nil
}

// buildACL 把下发的规则编译为网关侧强制引擎（空规则集 = 默认拒绝）。
func buildACL(st *regclient.State) (*acl.Engine, error) {
	rules := make([]acl.Rule, 0, len(st.ACL))
	for _, r := range st.ACL {
		rules = append(rules, acl.Rule{
			ID:         r.Id,
			SourceVNet: r.SourceVnet,
			DestVNet:   r.DestVnet,
			Protocol:   r.Protocol,
			Ports:      r.Ports,
		})
	}
	return acl.New(rules)
}

func (rt *routeTable) peerRoutes() []string {
	out := make([]string, 0, len(rt.peer))
	for _, e := range rt.peer {
		out = append(out, e.vnetPrefix.String())
	}
	return out
}

func (rt *routeTable) peerIDs() []peer.ID {
	seen := make(map[peer.ID]bool)
	var out []peer.ID
	for _, e := range rt.peer {
		if !seen[e.peer] {
			seen[e.peer] = true
			out = append(out, e.peer)
		}
	}
	return out
}

// matchPeer 最长前缀匹配目标虚拟地址归属的网关。
func (rt *routeTable) matchPeer(dst net.IP) (peer.ID, bool) {
	var best peer.ID
	bestOnes := -1
	for _, e := range rt.peer {
		if e.vnetPrefix.Contains(dst) {
			if ones, _ := e.vnetPrefix.Mask.Size(); ones > bestOnes {
				best, bestOnes = e.peer, ones
			}
		}
	}
	return best, bestOnes >= 0
}

// toVnet 本网真实地址 → 虚拟地址。
func (rt *routeTable) toVnet(ip net.IP) (net.IP, bool) {
	for _, m := range rt.own {
		if m.real.Contains(ip) {
			return vnet.Translate(ip, m.real, m.vnet), true
		}
	}
	return nil, false
}

// toReal 本网虚拟地址 → 真实地址。
func (rt *routeTable) toReal(ip net.IP) (net.IP, bool) {
	for _, m := range rt.own {
		if m.vnet.Contains(ip) {
			return vnet.Translate(ip, m.vnet, m.real), true
		}
	}
	return nil, false
}

// srcBelongsToPeer 校验隧道来包的源地址属于该对端网关的虚拟段（反伪源）。
func (rt *routeTable) srcBelongsToPeer(from peer.ID, src net.IP) bool {
	for _, e := range rt.peer {
		if e.peer == from && e.vnetPrefix.Contains(src) {
			return true
		}
	}
	return false
}

type datapathStats struct {
	rxFromLAN    atomic.Uint64
	txToTunnel   atomic.Uint64
	rxFromTunnel atomic.Uint64
	txToLAN      atomic.Uint64
	dropLAN      atomic.Uint64
	dropTunnel   atomic.Uint64
	dropSend     atomic.Uint64
	dropACL      atomic.Uint64
}

func (s *datapathStats) log(log *slog.Logger) {
	log.Info("datapath stats",
		"rx_lan", s.rxFromLAN.Load(),
		"tx_tunnel", s.txToTunnel.Load(),
		"rx_tunnel", s.rxFromTunnel.Load(),
		"tx_lan", s.txToLAN.Load(),
		"drop_lan", s.dropLAN.Load(),
		"drop_tunnel", s.dropTunnel.Load(),
		"drop_send", s.dropSend.Load(),
		"drop_acl", s.dropACL.Load(),
	)
}

type Datapath struct {
	log       *slog.Logger
	dev       packetIO
	table     atomic.Pointer[routeTable]
	aclEngine atomic.Pointer[acl.Engine]
	tunnels   tunnelSender
	audit     *auditLogger
	mssLimit  atomic.Uint32 // 0 = 不夹紧；中心配置热更
	stats     datapathStats
}

func newDatapath(log *slog.Logger, dev packetIO, table *routeTable, tunnels tunnelSender, mssLimit uint16) *Datapath {
	d := &Datapath{log: log, dev: dev, tunnels: tunnels, audit: newAuditLogger(log)}
	d.mssLimit.Store(uint32(mssLimit))
	d.table.Store(table)
	return d
}

// setMSSLimit 原子更新 MSS 夹紧上限（中心配置热更）。
func (d *Datapath) setMSSLimit(v uint16) {
	d.mssLimit.Store(uint32(v))
}

// mssLimitFor 按中心配置推导 MSS 夹紧上限（MTU - 40；关闭或无意义时 0）。
func mssLimitFor(conf *protocol.NodeConfig) uint16 {
	if conf != nil && conf.MssClamp && conf.TunMtu > 40 {
		return uint16(conf.TunMtu - 40)
	}
	return 0
}

// setTable 原子替换路由表（注册快照更新时由数据面重建）。
func (d *Datapath) setTable(t *routeTable) {
	d.table.Store(t)
}

// setACL 原子替换 ACL 引擎；未设置（nil）表示不启用强制（仅测试/调试）。
func (d *Datapath) setACL(e *acl.Engine) {
	d.aclEngine.Store(e)
}

// Run 阻塞读取 tun 直至 ctx 结束或设备错误。
func (d *Datapath) Run(ctx context.Context) error {
	buf := make([]byte, maxPacketSize)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, err := d.dev.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tun read: %w", err)
		}
		if n <= 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		d.handleFromLAN(ctx, pkt)
	}
}

// handleFromLAN 处理本网设备发出的包：SNAT（真实→虚拟）后经隧道发往归属网关。
func (d *Datapath) handleFromLAN(ctx context.Context, pkt []byte) {
	h, err := parseIPv4(pkt)
	if err != nil || h.fragment {
		d.stats.dropLAN.Add(1)
		return
	}
	d.stats.rxFromLAN.Add(1)

	dst := net.IP(h.dst[:])
	table := d.table.Load()
	toPeer, ok := table.matchPeer(dst)
	if !ok {
		d.stats.dropLAN.Add(1)
		d.log.Debug("drop LAN packet: no route for dst", "dst", dst.String(), "peer_routes", table.peerRoutes())
		return
	}
	newSrc, ok := table.toVnet(net.IP(h.src[:]))
	if !ok {
		d.stats.dropLAN.Add(1)
		d.log.Debug("drop LAN packet: src outside reachable subnets", "src", net.IP(h.src[:]).String())
		return
	}
	sport, dport := l4Ports(pkt, h)
	if allowed, _ := d.audit.check(d.aclEngine.Load(), newSrc, dst, h.proto, sport, dport, len(pkt)); !allowed {
		d.stats.dropACL.Add(1)
		return
	}
	if lim := uint16(d.mssLimit.Load()); lim > 0 {
		_, _ = clampTCPMSS(pkt, lim)
	}
	if err := rewriteAddrs(pkt, newSrc, dst); err != nil {
		d.stats.dropLAN.Add(1)
		return
	}
	d.stats.txToTunnel.Add(1)
	if err := d.tunnels.Send(ctx, toPeer, pkt); err != nil {
		d.stats.dropSend.Add(1)
		d.log.Debug("tunnel send failed", "peer", toPeer.String(), "err", err)
	}
}

// handleFromTunnel 处理隧道入包：校验源属对端虚拟段，DNAT（虚拟→真实）后注入 tun。
func (d *Datapath) handleFromTunnel(from peer.ID, pkt []byte) {
	h, err := parseIPv4(pkt)
	if err != nil || h.fragment {
		d.stats.dropTunnel.Add(1)
		return
	}
	src := net.IP(h.src[:])
	table := d.table.Load()
	if !table.srcBelongsToPeer(from, src) {
		d.stats.dropTunnel.Add(1)
		d.log.Debug("drop spoofed tunnel packet", "from", from.String(), "src", src.String())
		return
	}
	dst := net.IP(h.dst[:])
	newDst, ok := table.toReal(dst)
	if !ok {
		d.stats.dropTunnel.Add(1)
		return
	}
	sport, dport := l4Ports(pkt, h)
	if allowed, _ := d.audit.check(d.aclEngine.Load(), src, dst, h.proto, sport, dport, len(pkt)); !allowed {
		d.stats.dropACL.Add(1)
		return
	}
	d.stats.rxFromTunnel.Add(1)
	if lim := uint16(d.mssLimit.Load()); lim > 0 {
		_, _ = clampTCPMSS(pkt, lim)
	}
	if err := rewriteAddrs(pkt, src, newDst); err != nil {
		d.stats.dropTunnel.Add(1)
		d.log.Debug("tunnel rewrite failed", "from", from.String(), "err", err)
		return
	}
	if _, err := d.dev.Write(pkt); err != nil {
		d.stats.dropTunnel.Add(1)
		d.log.Debug("tun write failed", "err", err)
		return
	}
	d.stats.txToLAN.Add(1)
}

// runDatapath 按中心 NodeConfig（MTU/MSS 开关）打开 TUN、配置虚拟地址与路由、
// 启动数据循环；ACL 默认拒绝并周期跟随注册快照更新（state_cache 供降级）；
// 配置热更（MSS）在快照 revision 变化时应用。
func runDatapath(ctx context.Context, node *p2p.Node, client *regclient.Client, cfg *Config, conf *protocol.NodeConfig, log *slog.Logger, metricsReg *prometheus.Registry) error {
	var live *regclient.State
	for live == nil || len(live.Vnets) == 0 {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
		live = client.State()
	}

	st := live
	if cache := loadStateCache(cfg.StateCache); cache != nil && cache.Revision >= live.Revision {
		log.Info("using cached control-plane state", "cache_revision", cache.Revision, "live_revision", live.Revision)
		st = cache
	}

	table, err := buildRouteTable(node.Host.ID(), st)
	if err != nil {
		return err
	}
	engine, err := buildACL(st)
	if err != nil {
		return err
	}

	dev, err := OpenTUN(cfg.TUN.Name, int(conf.TunMtu), log)
	if err != nil {
		return err
	}
	defer dev.Close()

	mssLimit := mssLimitFor(conf)

	tunnels := newTunnelManager(node.Host, client, log)
	d := newDatapath(log, dev, table, tunnels, mssLimit)
	d.setACL(engine)
	tunnels.setRx(d.handleFromTunnel)
	node.Host.SetStreamHandler(tunnelProtocolID, tunnels.handleInboundStream)
	if metricsReg != nil {
		metricsReg.MustRegister(newDatapathCollector(d))
	}

	// 网关虚拟地址（tun0 上的自身身份），及对端虚拟段路由
	vipCIDR := ""
	if len(st.Vnets) > 0 && st.Vnets[0].GatewayVip != "" {
		if _, vn, err := net.ParseCIDR(st.Vnets[0].VnetCidr); err == nil {
			ones, _ := vn.Mask.Size()
			vipCIDR = fmt.Sprintf("%s/%d", st.Vnets[0].GatewayVip, ones)
		}
	}
	peerRoutes := table.peerRoutes()
	if err := dev.Configure(ctx, vipCIDR, peerRoutes); err != nil {
		return err
	}
	if err := saveStateCache(cfg.StateCache, st); err != nil {
		log.Warn("save state cache failed", "err", err)
	}
	log.Info("datapath ready",
		"tun", dev.Name(),
		"vip", vipCIDR,
		"peer_routes", peerRoutes,
		"acl_rules", engine.RuleCount(),
		"mss_limit", mssLimit,
		"config_revision", conf.ConfigRevision,
	)

	// 跟踪注册快照：路由/ACL/对端变化时重建并落缓存
	installed := make(map[string]bool, len(peerRoutes))
	for _, r := range peerRoutes {
		installed[r] = true
	}
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		lastRev := st.Revision
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			cur := client.State()
			if cur == nil {
				continue
			}
			if cur.Revision != lastRev {
				lastRev = cur.Revision
				newTable, err := buildRouteTable(node.Host.ID(), cur)
				if err != nil {
					log.Warn("rebuild route table", "err", err)
				} else {
					newEngine, err := buildACL(cur)
					if err != nil {
						log.Warn("rebuild acl", "err", err)
					} else {
						d.setTable(newTable)
						d.setACL(newEngine)
						for _, r := range newTable.peerRoutes() {
							if installed[r] {
								continue
							}
							if err := dev.AddRoute(ctx, r); err != nil {
								log.Warn("add route failed", "route", r, "err", err)
								continue
							}
							installed[r] = true
						}
						if err := saveStateCache(cfg.StateCache, cur); err != nil {
							log.Warn("save state cache failed", "err", err)
						}
						log.Info("state updated",
							"revision", cur.Revision,
							"peer_routes", newTable.peerRoutes(),
							"acl_rules", newEngine.RuleCount(),
						)
					}
					// 配置热更：MSS 夹紧即时生效（MTU/开关类变更由 watchConfig 提示重启）
					if cur.Config != nil {
						if newMSS := mssLimitFor(cur.Config); newMSS != uint16(d.mssLimit.Load()) {
							d.setMSSLimit(newMSS)
							log.Info("config applied: mss limit",
								"mss_limit", newMSS,
								"config_revision", cur.Config.ConfigRevision)
						}
					}
				}
			}
			// 补建隧道可能因拨号阻塞数秒：需与状态重建解耦
			for _, pid := range d.table.Load().peerIDs() {
				go tunnels.ensureIfMissing(ctx, pid)
			}
		}
	}()
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		var last [7]uint64
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				cur := [7]uint64{
					d.stats.rxFromLAN.Load(), d.stats.txToTunnel.Load(),
					d.stats.rxFromTunnel.Load(), d.stats.txToLAN.Load(),
					d.stats.dropLAN.Load(), d.stats.dropTunnel.Load(), d.stats.dropSend.Load(),
				}
				if cur != last {
					last = cur
					d.stats.log(log)
				}
			}
		}
	}()

	// 上下文取消时关闭设备，解除阻塞中的 tun 读取
	go func() {
		<-ctx.Done()
		_ = dev.Close()
	}()

	err = d.Run(ctx)
	d.stats.log(log)
	tunnels.CloseAll()
	return err
}
