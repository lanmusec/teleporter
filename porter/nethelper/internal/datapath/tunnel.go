package datapath

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/dnsproxy"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/socks"
)

const nicID = tcpip.NICID(1)

// Tunnel owns the gVisor stack, TUN pump, DNS proxy, and active proxy flows.
// The platform backend owns routing and OS DNS changes; this package never
// installs an OS default route.
type Tunnel struct {
	ctx    context.Context
	cancel context.CancelFunc
	dev    Device
	link   *channel.Endpoint
	stack  *stack.Stack

	alloc   *dnsproxy.Allocator
	handler *dnsproxy.Handler

	started time.Time
	stats   counters
	log     *slog.Logger

	mu          sync.RWMutex
	socksClient *socks.Client
	policy      dnsproxy.Policy
	upstreams   []netip.AddrPort
	udpEnabled  bool

	flowMu     sync.Mutex
	flowClosed bool
	flows      sync.WaitGroup
	pumps      sync.WaitGroup
	tcpSlots   chan struct{}
	udpSlots   chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error

	done    chan struct{}
	errOnce sync.Once
	runErr  error
}

// Start attaches a gVisor netstack to dev and starts forwarding. On error the
// device is closed; on success the Tunnel owns it.
func Start(dev Device, cfg Config) (*Tunnel, error) {
	return startTunnel(dev, cfg, nil)
}

// startTunnel allows tests to inject a DNS upstream instead of dialing the
// configured resolver. Production always passes nil.
func startTunnel(dev Device, cfg Config, injected dnsproxy.Upstream) (*Tunnel, error) {
	if dev == nil {
		return nil, errors.New("TUN device is required")
	}
	norm, err := normalizeConfig(cfg)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	client, err := socks.NewClient(norm.SocksAddr, nil)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	policy := dnsproxy.Policy{
		Egress:   norm.Egress,
		Suffixes: norm.DNSSuffixes,
		Fallback: norm.DNSFallback,
	}
	t := &Tunnel{
		ctx:         ctx,
		cancel:      cancel,
		dev:         dev,
		alloc:       dnsproxy.NewAllocator(model.FakePool),
		started:     time.Now(),
		log:         norm.Logger,
		socksClient: client,
		policy:      policy,
		upstreams:   append([]netip.AddrPort(nil), norm.UpstreamDNS...),
		udpEnabled:  norm.UDPEnabled,
		done:        make(chan struct{}),
		tcpSlots:    make(chan struct{}, maxTCPFlows),
		udpSlots:    make(chan struct{}, maxUDPFlows),
	}
	upstream := injected
	if upstream == nil {
		upstream = dnsproxy.NewUpstreamClient(t.upstreamConfigs, t.dialUpstreamSOCKS)
	}
	t.handler = dnsproxy.NewHandler(policy, t.alloc, upstream)

	if err := t.buildStack(); err != nil {
		cancel()
		_ = dev.Close()
		return nil, err
	}
	t.pumps.Add(2)
	go t.readLoop()
	go t.writeLoop()
	return t, nil
}

func (t *Tunnel) buildStack() error {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(1024, model.MTU, "")
	if err := tcpipError(s.CreateNIC(nicID, link)); err != nil {
		s.Close()
		return fmt.Errorf("create netstack NIC: %w", err)
	}
	if err := tcpipError(s.SetPromiscuousMode(nicID, true)); err != nil {
		s.Close()
		return fmt.Errorf("enable netstack promiscuous mode: %w", err)
	}
	if err := tcpipError(s.SetSpoofing(nicID, true)); err != nil {
		s.Close()
		return fmt.Errorf("enable netstack spoofing: %w", err)
	}
	tunAddr := tcpip.AddrFrom4(model.TUNPrefix.Addr().As4())
	if err := tcpipError(s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tunAddr, PrefixLen: model.TUNPrefix.Bits()},
	}, stack.AddressProperties{})); err != nil {
		s.Close()
		return fmt.Errorf("add TUN address to netstack: %w", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	tcpForwarder := tcp.NewForwarder(s, 0, maxTCPFlows, t.handleTCP)
	udpForwarder := udp.NewForwarder(s, t.handleUDP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	t.stack = s
	t.link = link
	return nil
}

// Update swaps the SOCKS target and DNS/egress policy. Existing flows keep
// using the SOCKS client they started with; new flows use the new policy.
func (t *Tunnel) Update(cfg Config) error {
	if t.closed.Load() {
		return errors.New("TUN datapath is closed")
	}
	norm, err := normalizeConfig(cfg)
	if err != nil {
		return err
	}
	client, err := socks.NewClient(norm.SocksAddr, nil)
	if err != nil {
		return err
	}
	policy := dnsproxy.Policy{
		Egress:   norm.Egress,
		Suffixes: norm.DNSSuffixes,
		Fallback: norm.DNSFallback,
	}
	t.mu.Lock()
	t.socksClient = client
	t.policy = policy
	t.upstreams = append([]netip.AddrPort(nil), norm.UpstreamDNS...)
	t.udpEnabled = norm.UDPEnabled
	t.mu.Unlock()
	t.handler.UpdatePolicy(policy)
	t.log.Info("TUN datapath policy updated", "egress", len(policy.Egress), "udp", norm.UDPEnabled)
	return nil
}

func (t *Tunnel) Close() error {
	t.closeOnce.Do(func() {
		t.flowMu.Lock()
		t.flowClosed = true
		t.flowMu.Unlock()
		t.closed.Store(true)
		t.cancel()
		if err := t.dev.Close(); err != nil {
			t.closeErr = err
		}
		t.link.Close()
		t.stack.Close()
		t.pumps.Wait()
		t.flows.Wait()
		t.fail(nil)
	})
	return t.closeErr
}

func (t *Tunnel) Done() <-chan struct{} { return t.done }

// Err reports the first datapath failure. It is nil while running and after a
// clean Close.
func (t *Tunnel) Err() error {
	select {
	case <-t.done:
		return t.runErr
	default:
		return nil
	}
}

func (t *Tunnel) beginFlow() bool {
	t.flowMu.Lock()
	defer t.flowMu.Unlock()
	if t.flowClosed {
		return false
	}
	t.flows.Add(1)
	return true
}

func (t *Tunnel) endFlow() { t.flows.Done() }

func (t *Tunnel) fail(err error) {
	t.errOnce.Do(func() {
		t.runErr = err
		close(t.done)
	})
}

func (t *Tunnel) report(err error) {
	if err == nil || t.closed.Load() {
		return
	}
	t.log.Error("TUN datapath failed", "err", err)
	t.fail(err)
}

func (t *Tunnel) readLoop() {
	defer t.pumps.Done()
	bufs := make([][]byte, readBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, tunPacketOffset+readBufferSize)
	}
	sizes := make([]int, readBatchSize)
	for {
		n, err := t.dev.Read(bufs, sizes, tunPacketOffset)
		if err != nil {
			if !t.closed.Load() {
				t.report(fmt.Errorf("read TUN: %w", err))
			}
			return
		}
		for i := 0; i < n; i++ {
			if sizes[i] <= 0 || sizes[i] > len(bufs[i])-tunPacketOffset {
				continue
			}
			pkt := bufs[i][tunPacketOffset : tunPacketOffset+sizes[i]]
			if len(pkt) < header.IPv4MinimumSize || pkt[0]>>4 != 4 {
				continue
			}
			data := append([]byte(nil), pkt...)
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			t.link.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
	}
}

func (t *Tunnel) writeLoop() {
	defer t.pumps.Done()
	buf := make([]byte, tunPacketOffset+model.MTU)
	for {
		pkt := t.link.ReadContext(t.ctx)
		if pkt == nil {
			if !t.closed.Load() && t.ctx.Err() == nil {
				t.report(errors.New("netstack outbound queue closed"))
			}
			return
		}
		view := pkt.ToView()
		data := view.AsSlice()
		if need := tunPacketOffset + len(data); need > len(buf) {
			buf = make([]byte, need)
		}
		out := buf[:tunPacketOffset+len(data)]
		copy(out[tunPacketOffset:], data)
		n, err := t.dev.Write([][]byte{out}, tunPacketOffset)
		view.Release()
		pkt.DecRef()
		if err != nil {
			if !t.closed.Load() {
				t.report(fmt.Errorf("write TUN: %w", err))
			}
			return
		}
		if n != 1 {
			t.report(fmt.Errorf("write TUN: wrote %d packets", n))
			return
		}
	}
}

func (t *Tunnel) currentSocks() *socks.Client {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.socksClient
}

func (t *Tunnel) upstreamConfigs() []dnsproxy.UpstreamConfig {
	t.mu.RLock()
	upstreams := append([]netip.AddrPort(nil), t.upstreams...)
	egress := append([]netip.Prefix(nil), t.policy.Egress...)
	t.mu.RUnlock()
	out := make([]dnsproxy.UpstreamConfig, 0, len(upstreams))
	for _, addr := range upstreams {
		out = append(out, dnsproxy.UpstreamConfig{
			Addr:     addr,
			ViaSOCKS: addr.Addr().Is4() && model.ContainsEgress(egress, addr.Addr()),
		})
	}
	return out
}

func (t *Tunnel) dialUpstreamSOCKS(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	client := t.currentSocks()
	if client == nil {
		return nil, errors.New("SOCKS client is not ready")
	}
	return client.DialContext(ctx, socks.TargetIP(addr.Addr(), addr.Port()))
}

// resolveTarget maps a captured destination to the target sent to SOCKS. Fake
// addresses must still map to an egress target at connect time. The returned
// release pins the fake mapping for the lifetime of the flow.
func (t *Tunnel) resolveTarget(addr tcpip.Address, port uint16) (socks.Target, func(), error) {
	dst, ok := netipFromTCPIP(addr)
	if !ok || !dst.Is4() {
		return socks.Target{}, nil, errors.New("only IPv4 targets are supported")
	}
	if mapping, ok := t.handler.Acquire(dst); ok {
		release := func() { t.handler.Release(dst) }
		switch mapping.Kind {
		case dnsproxy.KindIP:
			if !t.handler.Policy().InEgress(mapping.RealIP) {
				release()
				t.reject("fake target is no longer in egress", dst)
				return socks.Target{}, nil, errors.New("fake target is no longer in egress")
			}
			return socks.TargetIP(mapping.RealIP, port), release, nil
		case dnsproxy.KindDomain:
			target, err := socks.TargetDomain(mapping.Domain, port)
			if err != nil {
				release()
				t.reject("invalid fallback domain", dst)
				return socks.Target{}, nil, err
			}
			return target, release, nil
		default:
			release()
			return socks.Target{}, nil, errors.New("unknown fake-IP mapping")
		}
	}
	if !t.handler.Policy().InEgress(dst) {
		t.reject("target is outside egress", dst)
		return socks.Target{}, nil, fmt.Errorf("target %s is outside the gateway egress", dst)
	}
	return socks.TargetIP(dst, port), func() {}, nil
}

func (t *Tunnel) reject(reason string, addr netip.Addr) {
	t.stats.rejected.Add(1)
	t.log.Debug("rejected TUN target", "addr", addr, "reason", reason)
}

func isDNSDestination(addr tcpip.Address, port uint16) bool {
	dst, ok := netipFromTCPIP(addr)
	return ok && dst == model.DNSIP && port == 53
}

func netipFromTCPIP(addr tcpip.Address) (netip.Addr, bool) {
	b := addr.AsSlice()
	ip, ok := netip.AddrFromSlice(b)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func tcpipError(err tcpip.Error) error {
	if err == nil {
		return nil
	}
	return errors.New(err.String())
}

// Ensure wireguard/tun devices can be used without importing it elsewhere.
var _ Device = (tun.Device)(nil)
