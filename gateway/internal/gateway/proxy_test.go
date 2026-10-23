package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/proxyacl"
	"github.com/lanmusec/teleporter/shared/proxyproto"
	"github.com/lanmusec/teleporter/shared/regclient"
)

type fakeState struct {
	st *regclient.State
}

func (f fakeState) State() *regclient.State { return f.st }

type proxyEnv struct {
	gw         *p2p.Node
	cli        *p2p.Node
	srv        *proxyServer
	state      *regclient.State
	centerPriv libp2pcrypto.PrivKey
	devicePriv libp2pcrypto.PrivKey
	devicePeer peer.ID
	networkUID uint64
}

func newProxyEnv(t *testing.T, egress []string, rules []proxyacl.Rule, mutate func(*regclient.State)) *proxyEnv {
	t.Helper()
	centerPriv, centerPub, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	centerPubB, err := libp2pcrypto.MarshalPublicKey(centerPub)
	if err != nil {
		t.Fatal(err)
	}

	proxyRules := make([]*protocol.ProxyAclRule, 0, len(rules))
	for _, r := range rules {
		proxyRules = append(proxyRules, &protocol.ProxyAclRule{
			Id: r.ID, NetworkUid: r.NetworkUID, DestCidr: r.DestCIDR,
			Protocol: r.Protocol, Ports: r.Ports, Enabled: r.Enabled,
		})
	}
	networkUID := uint64(7)
	state := &regclient.State{
		Network:         "net-a",
		NetworkUID:      networkUID,
		CenterPublicKey: centerPubB,
		ProxyACL:        proxyRules,
		Config: &protocol.NodeConfig{
			ConfigRevision: 1,
			EgressCidrs:    egress,
			Proxy:          &protocol.ProxyConfig{MaxStreams: 16, IdleTimeoutSec: 3, UdpEnabled: true},
		},
		Revocations: &protocol.DeviceRevocations{},
		Revision:    1,
	}
	if mutate != nil {
		mutate(state)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	gwKey, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := p2p.New(p2p.Options{
		IdentityKey: gwKey,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("gateway host: %v", err)
	}
	t.Cleanup(func() { gw.Close() })
	cliKey, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := p2p.New(p2p.Options{IdentityKey: cliKey, Logger: logger})
	if err != nil {
		t.Fatalf("client host: %v", err)
	}
	t.Cleanup(func() { cli.Close() })
	devicePriv := cliKey
	devicePeer := cli.Host.ID()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cli.Host.Connect(ctx, peer.AddrInfo{ID: gw.Host.ID(), Addrs: gw.Host.Addrs()}); err != nil {
		t.Fatalf("connect: %v", err)
	}

	cfg := DefaultConfig()
	srv := newProxyServer(gw.Host, fakeState{st: state}, cfg, logger, newProxyMetrics(nil))
	srv.isDangerous = func(net.IP) bool { return false }
	srv.Start()
	return &proxyEnv{
		gw: gw, cli: cli, srv: srv, state: state,
		centerPriv: centerPriv, devicePriv: devicePriv, devicePeer: devicePeer,
		networkUID: networkUID,
	}
}

func (e *proxyEnv) open(t *testing.T) network.Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := e.cli.Host.NewStream(ctx, e.gw.Host.ID(), libp2pprotocol.ID(protocol.ProxyID))
	if err != nil {
		t.Fatalf("open proxy stream: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	return stream
}

func (e *proxyEnv) auth(t *testing.T, stream network.Stream, mutate func(*protocol.AuthRequest)) *protocol.ServerMessage {
	t.Helper()
	cred, err := devicecred.Issue(e.centerPriv, 11, 22, e.devicePeer, []uint64{e.networkUID}, 1, time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("issue credential: %v", err)
	}
	ts := time.Now().Unix()
	sig, err := devicecred.SignAuth(e.devicePriv, cred, devicecred.ActionProxy, e.gw.Host.ID().String(), ts)
	if err != nil {
		t.Fatalf("sign auth: %v", err)
	}
	raw, err := devicecred.Encode(cred)
	if err != nil {
		t.Fatal(err)
	}
	req := &protocol.AuthRequest{Credential: raw, Network: e.networkUID, Timestamp: ts, Signature: sig}
	if mutate != nil {
		mutate(req)
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_Auth{Auth: req},
	}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	resp, err := proxyproto.ReadServer(stream)
	if err != nil {
		t.Fatalf("read auth response: %v", err)
	}
	return resp
}

func expectProxyError(t *testing.T, stream network.Stream, want protocol.ProxyError_Code) {
	t.Helper()
	resp, err := proxyproto.ReadServer(stream)
	if err != nil {
		t.Fatalf("read error response: %v", err)
	}
	if resp.GetError() == nil || resp.GetError().GetCode() != want {
		t.Fatalf("response = %+v, want code %v", resp, want)
	}
}

func tcpEcho(t *testing.T) (host string, port uint32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint32(addr.Port)
}

func udpEcho(t *testing.T) (host string, port uint32) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	addr := conn.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), uint32(addr.Port)
}

func TestProxyTCPConnect(t *testing.T) {
	host, port := tcpEcho(t)
	env := newProxyEnv(t, []string{"127.0.0.1/32"}, []proxyacl.Rule{
		{ID: 1, NetworkUID: 7, DestCIDR: "127.0.0.1/32", Protocol: proxyacl.ProtocolTCP, Enabled: true},
	}, nil)

	stream := env.open(t)
	auth := env.auth(t, stream, nil)
	if auth.GetError() != nil || auth.GetAuth() == nil || !auth.GetAuth().UdpEnabled {
		t.Fatalf("auth response = %+v", auth)
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: host, Port: port}},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := proxyproto.ReadServer(stream)
	if err != nil || resp.GetConnect() == nil {
		t.Fatalf("connect response = %+v, %v", resp, err)
	}
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestProxyTargetDenied(t *testing.T) {
	host, port := tcpEcho(t)

	t.Run("acl", func(t *testing.T) {
		env := newProxyEnv(t, []string{"127.0.0.1/32"}, []proxyacl.Rule{
			{ID: 1, NetworkUID: 7, DestCIDR: "127.0.0.1/32", Protocol: proxyacl.ProtocolTCP, Ports: "1", Enabled: true},
		}, nil)
		stream := env.open(t)
		env.auth(t, stream, nil)
		if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
			Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: host, Port: port}},
		}); err != nil {
			t.Fatal(err)
		}
		expectProxyError(t, stream, protocol.ProxyError_CODE_ACL_DENIED)
	})

	t.Run("egress", func(t *testing.T) {
		env := newProxyEnv(t, []string{"10.0.0.0/8"}, []proxyacl.Rule{
			{ID: 1, NetworkUID: 7, DestCIDR: "127.0.0.1/32", Protocol: proxyacl.ProtocolTCP, Enabled: true},
		}, nil)
		stream := env.open(t)
		env.auth(t, stream, nil)
		if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
			Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: host, Port: port}},
		}); err != nil {
			t.Fatal(err)
		}
		expectProxyError(t, stream, protocol.ProxyError_CODE_EGRESS_DENIED)
	})
}

func TestProxyAuthRejected(t *testing.T) {
	t.Run("revoked device", func(t *testing.T) {
		env := newProxyEnv(t, []string{"127.0.0.1/32"}, nil, func(st *regclient.State) {
			st.Revocations = &protocol.DeviceRevocations{Epoch: 1, DeviceIds: []uint64{11}}
		})
		stream := env.open(t)
		resp := env.auth(t, stream, nil)
		if resp.GetError() == nil || resp.GetError().GetCode() != protocol.ProxyError_CODE_DEVICE_REVOKED {
			t.Fatalf("auth = %+v, want device revoked", resp)
		}
	})

	t.Run("wrong network", func(t *testing.T) {
		env := newProxyEnv(t, []string{"127.0.0.1/32"}, nil, nil)
		stream := env.open(t)
		resp := env.auth(t, stream, func(req *protocol.AuthRequest) { req.Network = 99 })
		if resp.GetError() == nil || resp.GetError().GetCode() != protocol.ProxyError_CODE_NETWORK_FORBIDDEN {
			t.Fatalf("auth = %+v, want network forbidden", resp)
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		env := newProxyEnv(t, []string{"127.0.0.1/32"}, nil, nil)
		stream := env.open(t)
		cred, _ := devicecred.Issue(env.centerPriv, 11, 22, env.devicePeer, []uint64{env.networkUID}, 1, time.Now(), time.Hour)
		ts := time.Now().Unix()
		sig, _ := devicecred.SignAuth(env.devicePriv, cred, devicecred.ActionProxy, "other-audience", ts)
		raw, _ := devicecred.Encode(cred)
		if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
			Kind: &protocol.ClientMessage_Auth{Auth: &protocol.AuthRequest{
				Credential: raw, Network: env.networkUID, Timestamp: ts, Signature: sig,
			}},
		}); err != nil {
			t.Fatal(err)
		}
		expectProxyError(t, stream, protocol.ProxyError_CODE_UNAUTHENTICATED)
	})
}

func TestProxyUDPAssociate(t *testing.T) {
	host, port := udpEcho(t)
	env := newProxyEnv(t, []string{"127.0.0.1/32"}, []proxyacl.Rule{
		{ID: 1, NetworkUID: 7, DestCIDR: "127.0.0.1/32", Protocol: proxyacl.ProtocolUDP, Enabled: true},
	}, nil)
	stream := env.open(t)
	if resp := env.auth(t, stream, nil); resp.GetAuth() == nil {
		t.Fatalf("auth response = %+v", resp)
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_UdpAssociate{UdpAssociate: &protocol.UDPAssociateRequest{}},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := proxyproto.ReadServer(stream)
	if err != nil || resp.GetUdpAssociate() == nil {
		t.Fatalf("udp associate = %+v, %v", resp, err)
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_UdpPacket{UdpPacket: &protocol.UDPPacket{Host: host, Port: port, Data: []byte("dns")}},
	}); err != nil {
		t.Fatal(err)
	}
	reply, err := proxyproto.ReadServer(stream)
	if err != nil {
		t.Fatalf("udp reply: %v", err)
	}
	pkt := reply.GetUdpPacket()
	if pkt == nil || string(pkt.Data) != "dns" || uint32(port) != pkt.Port {
		t.Fatalf("udp reply = %+v", reply)
	}
}

func TestProxyUDPDisabled(t *testing.T) {
	env := newProxyEnv(t, []string{"127.0.0.1/32"}, nil, func(st *regclient.State) {
		st.Config.Proxy.UdpEnabled = false
	})
	stream := env.open(t)
	resp := env.auth(t, stream, nil)
	if resp.GetAuth() == nil || resp.GetAuth().UdpEnabled {
		t.Fatalf("auth = %+v, want udp disabled", resp)
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_UdpAssociate{UdpAssociate: &protocol.UDPAssociateRequest{}},
	}); err != nil {
		t.Fatal(err)
	}
	expectProxyError(t, stream, protocol.ProxyError_CODE_UDP_DISABLED)
}

func TestProxyStreamLimit(t *testing.T) {
	env := newProxyEnv(t, []string{"127.0.0.1/32"}, nil, func(st *regclient.State) {
		st.Config.Proxy.MaxStreams = 1
	})
	first := env.open(t)
	if resp := env.auth(t, first, nil); resp.GetAuth() == nil {
		t.Fatalf("first auth = %+v", resp)
	}
	second := env.open(t)
	expectProxyError(t, second, protocol.ProxyError_CODE_LIMIT_EXCEEDED)
}

func TestProxyAuthRequiresState(t *testing.T) {
	env := newProxyEnv(t, []string{"127.0.0.1/32"}, nil, nil)
	env.srv.client = fakeState{}
	stream := env.open(t)
	expectProxyError(t, stream, protocol.ProxyError_CODE_INTERNAL)
}

func TestAuthorizeDomainAndDangerous(t *testing.T) {
	_, egress, _ := net.ParseCIDR("127.0.0.1/32")
	_, lan, _ := net.ParseCIDR("10.1.0.0/16")
	_, lanEgress, _ := net.ParseCIDR("10.0.0.0/8")
	acl, err := proxyacl.New([]proxyacl.Rule{
		{ID: 1, DestCIDR: "10.1.2.0/24", Protocol: proxyacl.ProtocolTCP, Ports: "443", Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(ctx context.Context, host string) ([]net.IP, error) {
		if host == "svc.internal" {
			return []net.IP{net.ParseIP("10.1.2.9")}, nil
		}
		if host == "loopback.internal" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	st := &proxyState{
		egress: []*net.IPNet{egress, lanEgress}, acl: acl,
		isDangerous: proxyacl.IsDangerous, resolve: resolve,
	}
	ip, code, _ := st.authorize("svc.internal", 443, proxyacl.ProtocolTCP)
	if code != protocol.ProxyError_CODE_UNSPECIFIED || ip.String() != "10.1.2.9" {
		t.Fatalf("domain allow = %v, %v", ip, code)
	}
	_, code, _ = st.authorize("svc.internal", 80, proxyacl.ProtocolTCP)
	if code != protocol.ProxyError_CODE_ACL_DENIED {
		t.Fatalf("port deny = %v", code)
	}
	_, code, _ = st.authorize("loopback.internal", 443, proxyacl.ProtocolTCP)
	if code != protocol.ProxyError_CODE_EGRESS_DENIED {
		t.Fatalf("dangerous address = %v, want egress denied", code)
	}
	_, code, _ = st.authorize("missing.internal", 443, proxyacl.ProtocolTCP)
	if code != protocol.ProxyError_CODE_TARGET_UNREACHABLE {
		t.Fatalf("nxdomain = %v", code)
	}
	_ = lan
}
