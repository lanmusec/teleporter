package gateway

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// TUNDevice 封装 tun 设备与内核配置（地址/路由注入与清理）。
// 需要 CAP_NET_ADMIN 与 /dev/net/tun（systemd 部署见 deploy/）。
type TUNDevice struct {
	dev       tun.Device
	name      string
	log       *slog.Logger
	routeMu   sync.Mutex
	routes    []string // 已注入的对端虚拟段（Close 时清理）
	readBufs  [][]byte
	readSizes []int
	pending   [][]byte
	closeOnce sync.Once
	closeErr  error
}

func OpenTUN(name string, mtu int, log *slog.Logger) (*TUNDevice, error) {
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("create tun %q: %w (需要 CAP_NET_ADMIN 与 /dev/net/tun)", name, err)
	}
	devName, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, err
	}
	return &TUNDevice{dev: dev, name: devName, log: log}, nil
}

const (
	// wireguard-go 的 Linux tun 默认启用 IFF_VNET_HDR：
	// 读写都需在缓冲区前预留 virtio 头（写侧为全零即可，即不请求 offload）。
	virtioNetHdrLen = 10
	// 内核在 offload 开启时会把多个 TCP/UDP 段合并为 GSO 大帧，
	// 单缓冲读取会得到 ErrTooManySegments；按批读取并逐个交付。
	readBatch = 64
)

func (d *TUNDevice) Name() string { return d.name }

func (d *TUNDevice) Read(p []byte) (int, error) {
	if len(d.pending) == 0 {
		if d.readBufs == nil {
			d.readBufs = make([][]byte, readBatch)
			for i := range d.readBufs {
				d.readBufs[i] = make([]byte, virtioNetHdrLen+maxPacketSize)
			}
			d.readSizes = make([]int, readBatch)
		}
		n, err := d.dev.Read(d.readBufs, d.readSizes, virtioNetHdrLen)
		if err != nil {
			return 0, err
		}
		for i := 0; i < n; i++ {
			sz := d.readSizes[i]
			pkt := make([]byte, sz)
			copy(pkt, d.readBufs[i][virtioNetHdrLen:virtioNetHdrLen+sz])
			d.pending = append(d.pending, pkt)
		}
	}
	if len(d.pending) == 0 {
		return 0, nil
	}
	pkt := d.pending[0]
	d.pending = d.pending[1:]
	if len(pkt) > len(p) {
		return 0, fmt.Errorf("packet too large for buffer: %d", len(pkt))
	}
	copy(p, pkt)
	return len(pkt), nil
}

func (d *TUNDevice) Write(p []byte) (int, error) {
	buf := make([]byte, virtioNetHdrLen+len(p))
	copy(buf[virtioNetHdrLen:], p)
	n, err := d.dev.Write([][]byte{buf}, virtioNetHdrLen)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

// Configure 拉起设备、配置虚拟地址与对端虚拟段路由。
func (d *TUNDevice) Configure(ctx context.Context, vipCIDR string, peerRoutes []string) error {
	if err := d.ip(ctx, "link", "set", "dev", d.name, "up"); err != nil {
		return err
	}
	if vipCIDR != "" {
		if err := d.ip(ctx, "addr", "replace", vipCIDR, "dev", d.name); err != nil {
			return err
		}
	}
	for _, r := range peerRoutes {
		if err := d.ip(ctx, "route", "replace", r, "dev", d.name); err != nil {
			return err
		}
		d.trackRoute(r)
	}
	return nil
}

// AddRoute 增量注入路由（对端虚拟段变化时使用）。
func (d *TUNDevice) AddRoute(ctx context.Context, cidr string) error {
	if err := d.ip(ctx, "route", "replace", cidr, "dev", d.name); err != nil {
		return err
	}
	d.trackRoute(cidr)
	return nil
}

// RemoveRoute 移除对端虚拟段路由（peering 撤销/停用同步时使用）。
// 路由已不存在（接口重建/外部清理）视为成功，避免反复告警。
func (d *TUNDevice) RemoveRoute(ctx context.Context, cidr string) error {
	out, err := exec.CommandContext(ctx, "ip", "route", "del", cidr, "dev", d.name).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "No such process") && !strings.Contains(msg, "Cannot find device") {
			return fmt.Errorf("ip route del %s dev %s: %v: %s", cidr, d.name, err, msg)
		}
	}
	d.routeMu.Lock()
	d.routes = slices.DeleteFunc(d.routes, func(r string) bool { return r == cidr })
	d.routeMu.Unlock()
	return nil
}

func (d *TUNDevice) trackRoute(cidr string) {
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	if !slices.Contains(d.routes, cidr) {
		d.routes = append(d.routes, cidr)
	}
}

func (d *TUNDevice) Close() error {
	d.closeOnce.Do(func() {
		d.routeMu.Lock()
		routes := append([]string(nil), d.routes...)
		d.routes = nil
		d.routeMu.Unlock()
		for _, r := range routes {
			out, err := exec.Command("ip", "route", "del", r, "dev", d.name).CombinedOutput()
			if err != nil {
				d.log.Debug("route cleanup failed", "route", r, "err", err, "out", strings.TrimSpace(string(out)))
			}
		}
		d.closeErr = d.dev.Close()
	})
	return d.closeErr
}

func (d *TUNDevice) ip(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
