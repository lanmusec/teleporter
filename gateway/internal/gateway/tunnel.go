package gateway

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"
	"github.com/quic-go/quic-go"

	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
)

const (
	tunnelProtocolID       = "/teleporter/tunnel/1.0.0"
	tunnelVersion     byte = 1
	maxPacketSize          = 1600
	upgradeCheckEvery      = 5 * time.Second
)

// frame = [1B 版本][IPv4 包]；stream 模式外层再加 uvarint 长度前缀。
func encodeFrame(pkt []byte) []byte {
	out := make([]byte, 1+len(pkt))
	out[0] = tunnelVersion
	copy(out[1:], pkt)
	return out
}

func decodeFrame(b []byte) ([]byte, error) {
	if len(b) < 1 || b[0] != tunnelVersion {
		return nil, errors.New("bad tunnel frame version")
	}
	return b[1:], nil
}

type tunnelManager struct {
	host   host.Host
	client *regclient.Client
	log    *slog.Logger

	rxMu sync.RWMutex
	rx   func(from peer.ID, pkt []byte)

	mu       sync.Mutex
	tunnels  map[peer.ID]*tunnel
	ensuring map[peer.ID]bool
}

func newTunnelManager(h host.Host, client *regclient.Client, log *slog.Logger) *tunnelManager {
	return &tunnelManager{
		host: h, client: client, log: log,
		tunnels:  make(map[peer.ID]*tunnel),
		ensuring: make(map[peer.ID]bool),
	}
}

func (m *tunnelManager) setRx(rx func(peer.ID, []byte)) {
	m.rxMu.Lock()
	m.rx = rx
	m.rxMu.Unlock()
}

func (m *tunnelManager) deliver(from peer.ID, pkt []byte) {
	m.rxMu.RLock()
	rx := m.rx
	m.rxMu.RUnlock()
	if rx != nil {
		rx(from, pkt)
	}
}

// Send 把 IP 包发往对端网关（需要时建立隧道）。失败时拆除隧道以便下次重建。
func (m *tunnelManager) Send(ctx context.Context, to peer.ID, pkt []byte) error {
	t, err := m.get(ctx, to)
	if err != nil {
		return err
	}
	if err := t.send(pkt); err != nil {
		m.drop(to, t)
		return err
	}
	return nil
}

// Ensure 预建立到对端的隧道（含接收循环）。
func (m *tunnelManager) Ensure(ctx context.Context, to peer.ID) {
	if _, err := m.get(ctx, to); err != nil {
		m.log.Warn("tunnel ensure failed", "peer", to.String(), "err", err)
	}
}

// ensureIfMissing 仅在缺少存活隧道时建立（周期巡检用，单飞、可并发调用）；
// 绑定连接已被 swarm 剪枝/更换的隧道会被重建。
func (m *tunnelManager) ensureIfMissing(ctx context.Context, to peer.ID) {
	m.mu.Lock()
	if t, ok := m.tunnels[to]; ok {
		if t.connActive() {
			m.mu.Unlock()
			return
		}
		delete(m.tunnels, to)
		t.close()
	}
	if m.ensuring[to] {
		m.mu.Unlock()
		return
	}
	m.ensuring[to] = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.ensuring, to)
		m.mu.Unlock()
	}()

	m.Ensure(ctx, to)
}

func (m *tunnelManager) get(ctx context.Context, to peer.ID) (*tunnel, error) {
	m.mu.Lock()
	if t, ok := m.tunnels[to]; ok && !t.isDead() {
		m.mu.Unlock()
		t.maybeUpgrade(ctx)
		return t, nil
	}
	m.mu.Unlock()

	t, err := newTunnel(ctx, m, to)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.tunnels[to] = t
	m.mu.Unlock()
	return t, nil
}

func (m *tunnelManager) drop(to peer.ID, t *tunnel) {
	m.mu.Lock()
	if cur, ok := m.tunnels[to]; ok && cur == t {
		delete(m.tunnels, to)
	}
	m.mu.Unlock()
	t.close()
}

func (m *tunnelManager) CloseAll() {
	m.mu.Lock()
	tunnels := m.tunnels
	m.tunnels = make(map[peer.ID]*tunnel)
	m.mu.Unlock()
	for _, t := range tunnels {
		t.close()
	}
}

// handleInboundStream 处理对端主动打开的隧道流（中继/无 datagram 环境）。
func (m *tunnelManager) handleInboundStream(stream network.Stream) {
	pid := stream.Conn().RemotePeer()
	m.log.Debug("inbound tunnel stream", "peer", pid.String())

	m.mu.Lock()
	t, ok := m.tunnels[pid]
	if !ok || t.isDead() {
		t = &tunnel{mgr: m, peer: pid, stream: stream, closeCh: make(chan struct{})}
		m.tunnels[pid] = t
		ok = false
	}
	m.mu.Unlock()

	if !ok {
		go t.readStream(stream)
	} else {
		// 已有隧道：额外入站流只读取，不用于发送
		go func() {
			defer stream.Close()
			readStreamFrames(stream, func(pkt []byte) { m.deliver(pid, pkt) })
		}()
	}
}

type tunnel struct {
	mgr  *tunnelManager
	peer peer.ID

	mu               sync.Mutex
	qc               *quic.Conn     // datagram 模式
	stream           network.Stream // stream 模式
	writeMu          sync.Mutex
	dead             bool
	lastUpgradeCheck time.Time

	closeCh   chan struct{}
	closeOnce sync.Once
}

func newTunnel(ctx context.Context, m *tunnelManager, to peer.ID) (*tunnel, error) {
	t := &tunnel{mgr: m, peer: to, closeCh: make(chan struct{})}
	if err := t.establish(ctx); err != nil {
		return nil, err
	}
	return t, nil
}

// establish 解析对端可达连接并选择承载：直连 QUIC -> datagram；否则 stream。
func (t *tunnel) establish(ctx context.Context) error {
	m := t.mgr
	conn, err := resolveConn(ctx, m.host, m.client, t.peer)
	if err != nil {
		return err
	}

	if !conn.Stat().Limited {
		var qc *quic.Conn
		if conn.As(&qc) {
			t.mu.Lock()
			t.qc = qc
			t.stream = nil
			t.mu.Unlock()
			go t.readDatagrams(ctx, qc)
			m.log.Info("tunnel established", "peer", t.peer.String(), "mode", "datagram")
			return nil
		}
	}

	// stream 模式（中继连接或非 QUIC 传输）；
	// 注意：swarm 的 NewStream 默认拒绝复用受限（中继）连接，须显式允许。
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stream, err := m.host.NewStream(
		network.WithAllowLimitedConn(sctx, "tunnel"), t.peer, libp2pprotocol.ID(tunnelProtocolID))
	if err != nil {
		return fmt.Errorf("open tunnel stream: %w", err)
	}
	t.mu.Lock()
	t.stream = stream
	t.qc = nil
	t.mu.Unlock()
	go t.readStream(stream)
	m.log.Info("tunnel established", "peer", t.peer.String(), "mode", "stream")
	return nil
}

// maybeUpgrade 当前走 stream（中继）且出现直连 QUIC 时，重建隧道升级直连。
func (t *tunnel) maybeUpgrade(ctx context.Context) {
	t.mu.Lock()
	limited := t.stream != nil
	last := t.lastUpgradeCheck
	t.lastUpgradeCheck = time.Now()
	t.mu.Unlock()
	if !limited || time.Since(last) < upgradeCheckEvery {
		return
	}
	for _, c := range t.mgr.host.Network().ConnsToPeer(t.peer) {
		if c.Stat().Limited {
			continue
		}
		var qc *quic.Conn
		if c.As(&qc) {
			t.mgr.log.Info("upgrading tunnel to direct datagram", "peer", t.peer.String())
			newT, err := newTunnel(ctx, t.mgr, t.peer)
			if err != nil {
				return
			}
			t.mgr.mu.Lock()
			if cur, ok := t.mgr.tunnels[t.peer]; ok && cur == t {
				t.mgr.tunnels[t.peer] = newT
			}
			t.mgr.mu.Unlock()
			t.close()
			return
		}
	}
}

func (t *tunnel) send(pkt []byte) error {
	frame := encodeFrame(pkt)
	t.mu.Lock()
	qc, stream := t.qc, t.stream
	t.mu.Unlock()

	if qc != nil {
		// 绑定连接可能已被 swarm 剪除（双向同时拨号产生重复连接）或被替换：
		// 在死连接上发 datagram 会静默黑洞，这里显式校验并触发重建。
		if !t.connActive() {
			return errors.New("tunnel connection superseded or closed")
		}
		err := qc.SendDatagram(frame)
		var tooLarge *quic.DatagramTooLargeError
		if errors.As(err, &tooLarge) {
			return fmt.Errorf("packet too large for datagram (%d bytes, max %d)", len(frame), tooLarge.MaxDatagramPayloadSize)
		}
		return err
	}
	if stream != nil {
		t.writeMu.Lock()
		defer t.writeMu.Unlock()
		var lenBuf [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(lenBuf[:], uint64(len(frame)))
		if _, err := stream.Write(lenBuf[:n]); err != nil {
			return err
		}
		if _, err := stream.Write(frame); err != nil {
			return err
		}
		return nil
	}
	return errors.New("tunnel has no transport")
}

func (t *tunnel) readDatagrams(ctx context.Context, qc *quic.Conn) {
	for {
		b, err := qc.ReceiveDatagram(ctx)
		if err != nil {
			t.markDead()
			return
		}
		pkt, err := decodeFrame(b)
		if err != nil {
			continue
		}
		t.mgr.deliver(t.peer, pkt)
	}
}

func (t *tunnel) readStream(stream network.Stream) {
	defer stream.Close()
	readStreamFrames(stream, func(pkt []byte) { t.mgr.deliver(t.peer, pkt) })
	t.markDead()
}

func readStreamFrames(stream network.Stream, onPacket func([]byte)) {
	rd := bufio.NewReaderSize(stream, 64*1024)
	for {
		n, err := binary.ReadUvarint(rd)
		if err != nil {
			return
		}
		if n == 0 || n > maxPacketSize {
			return
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(rd, frame); err != nil {
			return
		}
		pkt, err := decodeFrame(frame)
		if err != nil {
			continue
		}
		onPacket(pkt)
	}
}

func (t *tunnel) isDead() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dead
}

// connActive 校验隧道绑定的连接仍是当前对端的活跃连接。
func (t *tunnel) connActive() bool {
	t.mu.Lock()
	qc, stream, dead := t.qc, t.stream, t.dead
	t.mu.Unlock()
	if dead {
		return false
	}
	if qc != nil {
		if qc.Context().Err() != nil {
			return false
		}
		for _, c := range t.mgr.host.Network().ConnsToPeer(t.peer) {
			var x *quic.Conn
			if c.As(&x) && x == qc {
				return true
			}
		}
		return false
	}
	if stream != nil {
		sc := stream.Conn()
		for _, c := range t.mgr.host.Network().ConnsToPeer(t.peer) {
			if c == sc {
				return true
			}
		}
		return false
	}
	return false
}

func (t *tunnel) markDead() {
	t.mu.Lock()
	t.dead = true
	t.mu.Unlock()
}

func (t *tunnel) close() {
	t.closeOnce.Do(func() {
		close(t.closeCh)
		t.mu.Lock()
		stream, qc := t.stream, t.qc
		t.dead = true
		t.mu.Unlock()
		if stream != nil {
			stream.Reset()
		}
		_ = qc // datagram 模式不关闭底层连接（可能仍需用于其它流）
	})
}

// resolveConn 返回对端的可用连接：优先直连，否则中继；无连接时经注册中心查地址并拨号。
// 拨号竞争裁决：双方同时 Ensure 时，peer ID 较大的一方先短暂等待对端入站连接，
// 避免双向同时拨号产生重复连接（swarm 剪枝后各自绑定不同连接导致 datagram 黑洞）。
func resolveConn(ctx context.Context, h host.Host, client *regclient.Client, to peer.ID) (network.Conn, error) {
	if c := bestConn(h, to); c != nil {
		return c, nil
	}
	if h.ID().String() > to.String() {
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			time.Sleep(100 * time.Millisecond)
			if c := bestConn(h, to); c != nil {
				return c, nil
			}
		}
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := client.LookupPeer(rctx, to)
	if err != nil {
		return nil, fmt.Errorf("lookup peer: %w", err)
	}
	var ai peer.AddrInfo
	ai.ID = to
	ai.Addrs, err = p2p.ParseAddrs(append(append([]string{}, resp.Addrs...), resp.RelayAddrs...))
	if err != nil {
		return nil, err
	}
	if len(ai.Addrs) == 0 {
		return nil, fmt.Errorf("peer %s has no reachable addrs", to)
	}
	if err := h.Connect(rctx, ai); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if c := bestConn(h, to); c != nil {
		return c, nil
	}
	return nil, fmt.Errorf("no connection to %s after dial", to)
}

func bestConn(h host.Host, to peer.ID) network.Conn {
	var best network.Conn
	for _, c := range h.Network().ConnsToPeer(to) {
		if best == nil || (best.Stat().Limited && !c.Stat().Limited) {
			best = c
		}
	}
	return best
}
