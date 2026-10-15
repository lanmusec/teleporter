package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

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

func buildRouteTable(self peer.ID, resp *protocol.RegisterResp) (*routeTable, error) {
	rt := &routeTable{}
	for _, v := range resp.Vnets {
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
	for _, r := range resp.Routes {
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
	)
}

type Datapath struct {
	log      *slog.Logger
	dev      packetIO
	table    atomic.Pointer[routeTable]
	tunnels  tunnelSender
	mssLimit uint16
	stats    datapathStats
}

func newDatapath(log *slog.Logger, dev packetIO, table *routeTable, tunnels tunnelSender, mssLimit uint16) *Datapath {
	d := &Datapath{log: log, dev: dev, tunnels: tunnels, mssLimit: mssLimit}
	d.table.Store(table)
	return d
}

// setTable 原子替换路由表（注册快照更新时由数据面重建）。
func (d *Datapath) setTable(t *routeTable) {
	d.table.Store(t)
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
		return
	}
	newSrc, ok := table.toVnet(net.IP(h.src[:]))
	if !ok {
		d.stats.dropLAN.Add(1)
		return
	}
	if d.mssLimit > 0 {
		_, _ = clampTCPMSS(pkt, d.mssLimit)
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
	d.stats.rxFromTunnel.Add(1)
	if d.mssLimit > 0 {
		_, _ = clampTCPMSS(pkt, d.mssLimit)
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

// runDatapath 等待首次注册后打开 TUN、配置虚拟地址与路由、启动数据循环。
func runDatapath(ctx context.Context, node *p2p.Node, client *regclient.Client, cfg *Config, log *slog.Logger) error {
	var snap *protocol.RegisterResp
	for snap == nil {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
		snap = client.Snapshot()
	}

	table, err := buildRouteTable(node.Host.ID(), snap)
	if err != nil {
		return err
	}

	dev, err := OpenTUN(cfg.TUN, log)
	if err != nil {
		return err
	}
	defer dev.Close()

	mssLimit := uint16(0)
	if cfg.Datapath.MSSClamp && cfg.TUN.MTU > 40 {
		mssLimit = uint16(cfg.TUN.MTU - 40)
	}

	tunnels := newTunnelManager(node.Host, client, log)
	d := newDatapath(log, dev, table, tunnels, mssLimit)
	tunnels.setRx(d.handleFromTunnel)
	node.Host.SetStreamHandler(tunnelProtocolID, tunnels.handleInboundStream)

	// 网关虚拟地址（tun0 上的自身身份），及对端虚拟段路由
	vipCIDR := ""
	if len(snap.Vnets) > 0 && snap.Vnets[0].GatewayVip != "" {
		if _, vn, err := net.ParseCIDR(snap.Vnets[0].VnetCidr); err == nil {
			ones, _ := vn.Mask.Size()
			vipCIDR = fmt.Sprintf("%s/%d", snap.Vnets[0].GatewayVip, ones)
		}
	}
	peerRoutes := table.peerRoutes()
	if err := dev.Configure(ctx, vipCIDR, peerRoutes); err != nil {
		return err
	}
	log.Info("datapath ready",
		"tun", dev.Name(),
		"vip", vipCIDR,
		"peer_routes", peerRoutes,
		"mss_limit", mssLimit,
	)

	// 跟踪注册快照：路由/对端变化时重建表、注入新路由、补建隧道
	installed := make(map[string]bool, len(peerRoutes))
	for _, r := range peerRoutes {
		installed[r] = true
	}
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		lastRev := snap.Revision
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			cur := client.Snapshot()
			if cur == nil {
				continue
			}
			if cur.Revision != lastRev {
				lastRev = cur.Revision
				newTable, err := buildRouteTable(node.Host.ID(), cur)
				if err != nil {
					log.Warn("rebuild route table", "err", err)
				} else {
					d.setTable(newTable)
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
					log.Info("route table updated", "revision", cur.Revision, "peer_routes", newTable.peerRoutes())
				}
			}
			for _, pid := range d.table.Load().peerIDs() {
				tunnels.ensureIfMissing(ctx, pid)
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
