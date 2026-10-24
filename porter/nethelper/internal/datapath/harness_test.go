package datapath

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

const testClientIP = "10.0.0.100"

type memDevice struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemDevice() *memDevice {
	return &memDevice{
		in:     make(chan []byte, 1024),
		out:    make(chan []byte, 1024),
		closed: make(chan struct{}),
	}
}

func (d *memDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// Mirror wireguard/tun on Darwin, which needs room for its 4-byte header.
	if offset < tunPacketOffset {
		return 0, fmt.Errorf("read offset %d below %d", offset, tunPacketOffset)
	}
	select {
	case <-d.closed:
		return 0, net.ErrClosed
	case pkt := <-d.in:
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	}
}

func (d *memDevice) Write(bufs [][]byte, offset int) (int, error) {
	if offset < tunPacketOffset {
		return 0, fmt.Errorf("write offset %d below %d", offset, tunPacketOffset)
	}
	for _, buf := range bufs {
		pkt := append([]byte(nil), buf[offset:]...)
		select {
		case <-d.closed:
			return 0, net.ErrClosed
		case d.out <- pkt:
		}
	}
	return len(bufs), nil
}

func (d *memDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

type testClient struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	dev    *memDevice
	ctx    context.Context
	cancel context.CancelFunc
}

func newTestClient(t *testing.T, dev *memDevice) *testClient {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(1024, model.MTU, "")
	if err := tcpipError(s.CreateNIC(1, link)); err != nil {
		t.Fatalf("create client NIC: %v", err)
	}
	addr := tcpip.AddrFrom4(netip.MustParseAddr(testClientIP).As4())
	if err := tcpipError(s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24},
	}, stack.AddressProperties{})); err != nil {
		t.Fatalf("add client address: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	c := &testClient{stack: s, link: link, dev: dev, ctx: ctx, cancel: cancel}
	go c.deliverLoop()
	go c.receiveLoop()
	return c
}

func (c *testClient) deliverLoop() {
	for {
		pkt := c.link.ReadContext(c.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		data := append([]byte(nil), view.AsSlice()...)
		view.Release()
		pkt.DecRef()
		select {
		case <-c.ctx.Done():
			return
		case <-c.dev.closed:
			return
		case c.dev.in <- data:
		}
	}
}

func (c *testClient) receiveLoop() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.dev.closed:
			return
		case data := <-c.dev.out:
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			c.link.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
	}
}

func (c *testClient) Close() {
	c.cancel()
	c.link.Close()
	c.stack.Close()
}

func (c *testClient) dialTCP(ip netip.Addr, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, c.stack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(ip.As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (c *testClient) dialUDP(ip netip.Addr, port uint16) (net.Conn, error) {
	remote := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ip.As4()), Port: port}
	return gonet.DialUDP(c.stack, nil, &remote, ipv4.ProtocolNumber)
}

type fakeSOCKS struct {
	ln      net.Listener
	echoLn  net.Listener
	mu      sync.Mutex
	tcpSeen []string
	udpSeen []string
}

func newFakeSOCKS(t *testing.T) *fakeSOCKS {
	t.Helper()
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks: %v", err)
	}
	s := &fakeSOCKS{ln: ln, echoLn: echoLn}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = echoLn.Close()
	})
	go s.acceptLoop()
	go s.echoLoop()
	return s
}

func (s *fakeSOCKS) Addr() netip.AddrPort {
	return netip.MustParseAddrPort(s.ln.Addr().String())
}

func (s *fakeSOCKS) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *fakeSOCKS) echoLoop() {
	for {
		conn, err := s.echoLn.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()
	}
}

func (s *fakeSOCKS) handle(conn net.Conn) {
	defer conn.Close()
	if err := readSOCKSGreeting(conn); err != nil {
		return
	}
	cmd, host, port, err := readSOCKSRequest(conn)
	if err != nil {
		return
	}
	switch cmd {
	case 1:
		noteTarget(&s.mu, &s.tcpSeen, host, port)
		upstream, err := net.Dial("tcp4", s.echoLn.Addr().String())
		if err != nil {
			_ = writeSOCKSReply(conn, 1, netip.IPv4Unspecified(), 0)
			return
		}
		defer upstream.Close()
		if err := writeSOCKSReply(conn, 0, netip.IPv4Unspecified(), 0); err != nil {
			return
		}
		bridgeTestConns(conn, upstream)
	case 3:
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			_ = writeSOCKSReply(conn, 1, netip.IPv4Unspecified(), 0)
			return
		}
		defer udpConn.Close()
		bound := udpConn.LocalAddr().(*net.UDPAddr)
		bnd := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(bound.Port))
		if err := writeSOCKSReply(conn, 0, bnd.Addr(), bnd.Port()); err != nil {
			return
		}
		go s.udpEcho(udpConn)
		_, _ = io.Copy(io.Discard, conn)
	default:
		_ = writeSOCKSReply(conn, 7, netip.IPv4Unspecified(), 0)
	}
}

func (s *fakeSOCKS) udpEcho(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 4 {
			continue
		}
		if host, port, ok := parseSOCKSTarget(buf[:n], buf[3]); ok {
			noteTarget(&s.mu, &s.udpSeen, host, port)
		}
		if _, err := conn.WriteToUDP(buf[:n], addr); err != nil {
			return
		}
	}
}

func (s *fakeSOCKS) tcpTargets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.tcpSeen...)
}

func (s *fakeSOCKS) udpTargets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.udpSeen...)
}

func noteTarget(mu *sync.Mutex, list *[]string, host string, port uint16) {
	mu.Lock()
	*list = append(*list, net.JoinHostPort(host, strconv.Itoa(int(port))))
	mu.Unlock()
}

func bridgeTestConns(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		closeWrite(b)
	}()
	wg.Wait()
}

func readSOCKSGreeting(conn net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 5 {
		return fmt.Errorf("unexpected SOCKS version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	_, err := conn.Write([]byte{5, 0})
	return err
}

func readSOCKSRequest(r io.Reader) (byte, string, uint16, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != 5 {
		return 0, "", 0, fmt.Errorf("unexpected SOCKS version %d", hdr[0])
	}
	host, err := readSOCKSAddr(r, hdr[3])
	if err != nil {
		return 0, "", 0, err
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return 0, "", 0, err
	}
	return hdr[1], host, binary.BigEndian.Uint16(port[:]), nil
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return netip.AddrFrom4(b).String(), nil
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return netip.AddrFrom16(b).String(), nil
	default:
		return "", fmt.Errorf("unexpected ATYP %d", atyp)
	}
}

func writeSOCKSReply(w io.Writer, code byte, addr netip.Addr, port uint16) error {
	reply := []byte{5, code, 0}
	if addr.Is6() {
		a := addr.As16()
		reply = append(reply, 4)
		reply = append(reply, a[:]...)
	} else {
		a := addr.As4()
		reply = append(reply, 1)
		reply = append(reply, a[:]...)
	}
	reply = binary.BigEndian.AppendUint16(reply, port)
	_, err := w.Write(reply)
	return err
}

func parseSOCKSTarget(pkt []byte, atyp byte) (string, uint16, bool) {
	r := bytes.NewReader(pkt[4:])
	host, err := readSOCKSAddr(r, atyp)
	if err != nil {
		return "", 0, false
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return "", 0, false
	}
	return host, binary.BigEndian.Uint16(port[:]), true
}

type fakeDNS struct {
	answers map[string]netip.Addr
	mu      sync.Mutex
	queries []string
}

func newFakeDNS(answers map[string]netip.Addr) *fakeDNS {
	return &fakeDNS{answers: answers}
}

func (f *fakeDNS) Exchange(_ context.Context, query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	questions, err := p.AllQuestions()
	if err != nil || len(questions) != 1 {
		return nil, fmt.Errorf("invalid test query")
	}
	q := questions[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	f.mu.Lock()
	f.queries = append(f.queries, name)
	f.mu.Unlock()

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	if q.Type == dnsmessage.TypeA {
		if ip, ok := f.answers[name]; ok {
			if err := b.AResource(dnsmessage.ResourceHeader{
				Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60,
			}, dnsmessage.AResource{A: ip.As4()}); err != nil {
				return nil, err
			}
		}
	}
	return b.Finish()
}

func (f *fakeDNS) seen(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, q := range f.queries {
		if q == name {
			return true
		}
	}
	return false
}

type testEnv struct {
	tunnel *Tunnel
	client *testClient
	socks  *fakeSOCKS
	dns    *fakeDNS
}

func newTestEnv(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	dev := newMemDevice()
	client := newTestClient(t, dev)
	socks := newFakeSOCKS(t)
	dns := newFakeDNS(map[string]netip.Addr{
		"svc.egress.internal": netip.MustParseAddr("10.1.2.3"),
	})
	cfg := Config{
		SocksAddr:   socks.Addr(),
		Egress:      []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24")},
		UDPEnabled:  true,
		DNSFallback: true,
		DNSSuffixes: []string{"corp.lan"},
		UpstreamDNS: []netip.AddrPort{netip.MustParseAddrPort("10.1.2.53:53")},
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	tunnel, err := startTunnel(dev, cfg, dns)
	if err != nil {
		client.Close()
		t.Fatalf("start tunnel: %v", err)
	}
	t.Cleanup(func() {
		_ = tunnel.Close()
		client.Close()
	})
	return &testEnv{tunnel: tunnel, client: client, socks: socks, dns: dns}
}

func buildAQuery(name string) ([]byte, error) {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4321, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func parseFirstA(resp []byte) (netip.Addr, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		return netip.Addr{}, err
	}
	if !hdr.Response {
		return netip.Addr{}, fmt.Errorf("not a response")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return netip.Addr{}, err
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, rr := range answers {
		if body, ok := rr.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(body.A), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no A answer (rcode %d)", hdr.RCode)
}

func (e *testEnv) resolveAOverUDP(t *testing.T, name string) netip.Addr {
	t.Helper()
	conn, err := e.client.dialUDP(model.DNSIP, 53)
	if err != nil {
		t.Fatalf("dial DNS UDP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	query, err := buildAQuery(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("write DNS query: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read DNS response: %v", err)
	}
	ip, err := parseFirstA(buf[:n])
	if err != nil {
		t.Fatalf("parse DNS response: %v", err)
	}
	return ip
}

func (e *testEnv) resolveAOverTCP(t *testing.T, name string) netip.Addr {
	t.Helper()
	conn, err := e.client.dialTCP(model.DNSIP, 53)
	if err != nil {
		t.Fatalf("dial DNS TCP: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	query, err := buildAQuery(name)
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(msg[:2], uint16(len(query)))
	copy(msg[2:], query)
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write DNS TCP query: %v", err)
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		t.Fatalf("read DNS TCP length: %v", err)
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(length[:])))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read DNS TCP response: %v", err)
	}
	ip, err := parseFirstA(resp)
	if err != nil {
		t.Fatalf("parse DNS TCP response: %v", err)
	}
	return ip
}
