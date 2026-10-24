package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/lanmusec/teleporter/porter/engine/device"
	"github.com/lanmusec/teleporter/porter/engine/engine"
	"github.com/lanmusec/teleporter/porter/engine/rpc"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/proxyproto"
)

const (
	testNetworkUID = uint64(7)
	testDeviceID   = uint64(11)
	testUserID     = uint64(22)
)

type mockCenter struct {
	node    *p2p.Node
	priv    libp2pcrypto.PrivKey
	pub     libp2pcrypto.PubKey
	gw      *mockGateway
	revoked atomic.Bool
}

type mockGateway struct {
	node *p2p.Node
}

func startTCPEcho(t *testing.T) (string, uint16) {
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
	return addr.IP.String(), uint16(addr.Port)
}

func startMockGateway(t *testing.T, log *slog.Logger) *mockGateway {
	t.Helper()
	priv, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	node, err := p2p.New(p2p.Options{
		IdentityKey: priv,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Logger:      log,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	gw := &mockGateway{node: node}
	node.Host.SetStreamHandler(libp2pprotocol.ID(protocol.ProxyID), gw.handle)
	return gw
}

func (g *mockGateway) handle(stream network.Stream) {
	defer stream.Close()
	msg, err := proxyproto.ReadClient(stream)
	if err != nil || msg.GetAuth() == nil {
		return
	}
	if err := proxyproto.WriteServer(stream, &protocol.ServerMessage{Kind: &protocol.ServerMessage_Auth{
		Auth: &protocol.AuthResponse{PolicyRevision: 1, UdpEnabled: true, MaxStreams: 8},
	}}); err != nil {
		return
	}
	next, err := proxyproto.ReadClient(stream)
	if err != nil {
		return
	}
	if next.GetUdpAssociate() != nil {
		if err := proxyproto.WriteServer(stream, &protocol.ServerMessage{Kind: &protocol.ServerMessage_UdpAssociate{
			UdpAssociate: &protocol.UDPAssociateResponse{},
		}}); err != nil {
			return
		}
		for {
			msg, err := proxyproto.ReadClient(stream)
			if err != nil {
				return
			}
			pkt := msg.GetUdpPacket()
			if pkt == nil {
				return
			}
			if err := proxyproto.WriteServer(stream, &protocol.ServerMessage{Kind: &protocol.ServerMessage_UdpPacket{
				UdpPacket: &protocol.UDPPacket{Host: pkt.Host, Port: pkt.Port, Data: pkt.Data},
			}}); err != nil {
				return
			}
		}
	}
	req := next.GetConnect()
	if req == nil {
		return
	}
	target := net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))
	conn, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_ = proxyproto.WriteServer(stream, proxyproto.ErrorMessage(protocol.ProxyError_CODE_TARGET_UNREACHABLE, err.Error()))
		return
	}
	defer conn.Close()
	if err := proxyproto.WriteServer(stream, &protocol.ServerMessage{Kind: &protocol.ServerMessage_Connect{
		Connect: &protocol.ConnectResponse{},
	}}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(conn, stream); done <- struct{}{} }()
	go func() { _, _ = io.Copy(stream, conn); done <- struct{}{} }()
	<-done
}

func newMockCenter(t *testing.T, log *slog.Logger, gw *mockGateway) *mockCenter {
	t.Helper()
	priv, pub, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	node, err := p2p.New(p2p.Options{
		IdentityKey: priv,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Logger:      log,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	c := &mockCenter{node: node, priv: priv, pub: pub, gw: gw}
	node.Host.SetStreamHandler(libp2pprotocol.ID(protocol.ClientID), c.handle)
	return c
}

func (c *mockCenter) endpoint() string {
	return c.node.Host.Addrs()[0].String() + "/p2p/" + c.node.Host.ID().String()
}

func (c *mockCenter) issue(peerID peer.ID, now time.Time, revision uint64) (*protocol.DeviceCredential, error) {
	return devicecred.Issue(c.priv, testDeviceID, testUserID, peerID, []uint64{testNetworkUID}, revision, now, time.Hour)
}

func (c *mockCenter) directory() ([]*protocol.NetworkInfo, []*protocol.GatewayInfo) {
	nets := []*protocol.NetworkInfo{{Uid: testNetworkUID, Id: "net-a", Name: "Network A", PolicyRevision: 1}}
	gws := []*protocol.GatewayInfo{{
		NetworkUid:   testNetworkUID,
		PeerId:       []byte(c.gw.node.Host.ID()),
		Addrs:        p2p.AddrStrings(c.gw.node.Host.Addrs()),
		EgressCidrs:  []string{"127.0.0.1/32"},
		Version:      "test",
		ProxyEnabled: true,
	}}
	return nets, gws
}

func (c *mockCenter) handle(stream network.Stream) {
	defer stream.Close()
	var req protocol.ClientRequest
	if err := protocol.ReadMsg(stream, &req); err != nil {
		return
	}
	now := time.Now()
	var resp protocol.ClientResponse
	switch k := req.Kind.(type) {
	case *protocol.ClientRequest_Enroll:
		peerID := peer.ID(k.Enroll.PeerId)
		cred, err := c.issue(peerID, now, 1)
		if err != nil {
			return
		}
		pubB, _ := libp2pcrypto.MarshalPublicKey(c.pub)
		nets, gws := c.directory()
		resp.Kind = &protocol.ClientResponse_Enroll{Enroll: &protocol.EnrollResponse{
			Credential:       cred,
			Networks:         nets,
			Gateways:         gws,
			CenterPublicKey:  pubB,
			RenewIntervalSec: 3600,
		}}
	case *protocol.ClientRequest_Refresh:
		if c.revoked.Load() {
			resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{Code: protocol.ClientError_CODE_DEVICE_REVOKED, Message: "device revoked"}}
			break
		}
		auth := k.Refresh.GetAuth()
		cred, err := devicecred.Decode(auth.GetCredential())
		if err != nil {
			resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{Code: protocol.ClientError_CODE_UNAUTHORIZED, Message: "bad credential"}}
			break
		}
		if err := devicecred.VerifyAuth(c.pub, cred, devicecred.ActionRefresh, c.node.Host.ID().String(),
			auth.GetTimestamp(), auth.GetSignature(), now); err != nil {
			resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{Code: protocol.ClientError_CODE_UNAUTHORIZED, Message: err.Error()}}
			break
		}
		next, err := c.issue(peer.ID(cred.PeerId), now, 2)
		if err != nil {
			return
		}
		nets, gws := c.directory()
		resp.Kind = &protocol.ClientResponse_Refresh{Refresh: &protocol.RefreshResponse{
			Credential:       next,
			Networks:         nets,
			Gateways:         gws,
			RenewIntervalSec: 3600,
		}}
	default:
		resp.Kind = &protocol.ClientResponse_Error{Error: &protocol.ClientError{Code: protocol.ClientError_CODE_INVALID_REQUEST, Message: "unsupported"}}
	}
	_ = protocol.WriteMsg(stream, &resp)
}

func readErrorCode(t *testing.T, r *rpc.Reader, id uint64) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		msg, err := r.Read()
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if msg.Kind == rpc.KindEvent {
			continue
		}
		if msg.Kind != rpc.KindResponse || msg.ID != id {
			t.Fatalf("unexpected message: %+v", msg)
		}
		if msg.Error == nil {
			t.Fatalf("request %d succeeded, want error", id)
		}
		return msg.Error.Code
	}
	t.Fatalf("timeout waiting for response %d", id)
	return ""
}

func readResponse(t *testing.T, r *rpc.Reader, id uint64) json.RawMessage {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		msg, err := r.Read()
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		if msg.Kind == rpc.KindEvent {
			continue
		}
		if msg.Kind != rpc.KindResponse || msg.ID != id {
			t.Fatalf("unexpected message: %+v", msg)
		}
		if msg.Error != nil {
			t.Fatalf("request %d error: %v", id, msg.Error)
		}
		return msg.Result
	}
	t.Fatalf("timeout waiting for response %d", id)
	return nil
}

func TestControlEnrollProxyUnlockShutdown(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := startMockGateway(t, logger)
	center := newMockCenter(t, logger, gw)
	host, port := startTCPEcho(t)

	eng, err := engine.New(engine.Settings{SocksListen: "127.0.0.1:0", HTTPListen: "127.0.0.1:0"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(eng, logger, "test")
	if err != nil {
		t.Fatal(err)
	}
	serverConn, clientConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.ServeConn(ctx, serverConn) }()
	writer := rpc.NewWriter(clientConn)
	reader := rpc.NewReader(clientConn)

	if err := writer.WriteRequest(1, "hello", map[string]string{
		"protocol_version": rpc.ProtocolVersion, "app_version": "test", "nonce": "n",
	}); err != nil {
		t.Fatal(err)
	}
	_ = readResponse(t, reader, 1)

	// hello 之后再次 hello 且协议版本不匹配应拒绝。
	if err := writer.WriteRequest(10, "hello", map[string]string{"protocol_version": "0.0"}); err != nil {
		t.Fatal(err)
	}
	if code := readErrorCode(t, reader, 10); code != "version_mismatch" {
		t.Fatalf("version mismatch code = %q", code)
	}

	enrollParams, _ := json.Marshal(map[string]string{
		"center": center.endpoint(), "username": "alice", "password": "pw",
		"device_name": "pc", "platform": "linux",
	})
	if err := writer.WriteRequest(2, "enroll", json.RawMessage(enrollParams)); err != nil {
		t.Fatal(err)
	}
	var result engine.EnrollResult
	if err := json.Unmarshal(readResponse(t, reader, 2), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status.State != engine.StateOnline || result.Status.SocksAddr == "" || result.Status.HTTPAddr == "" {
		t.Fatalf("enroll status = %+v", result.Status)
	}
	if result.DeviceKey == "" || result.Credential == "" || result.CenterPublicKey == "" {
		t.Fatalf("enroll result missing secrets: %+v", result)
	}
	socksEcho(t, result.Status.SocksAddr, host, port)
	socksUDPEcho(t, result.Status.SocksAddr, host, port)
	httpProxyEcho(t, result.Status.HTTPAddr)

	if err := writer.WriteRequest(3, "refresh", nil); err != nil {
		t.Fatal(err)
	}
	var refreshed engine.Status
	if err := json.Unmarshal(readResponse(t, reader, 3), &refreshed); err != nil {
		t.Fatal(err)
	}
	if refreshed.State != engine.StateOnline {
		t.Fatalf("refresh status = %+v", refreshed)
	}

	center.revoked.Store(true)
	if err := writer.WriteRequest(4, "refresh", nil); err != nil {
		t.Fatal(err)
	}
	if code := readErrorCode(t, reader, 4); code != "device_revoked" {
		t.Fatalf("revoked refresh code = %q", code)
	}
	if st := eng.Status(); st.State != engine.StateUnauthorized || st.SocksAddr != "" || st.HTTPAddr != "" {
		t.Fatalf("listeners must be closed after revocation: %+v", st)
	}

	if err := writer.WriteRequest(5, "shutdown", nil); err != nil {
		t.Fatal(err)
	}
	_ = readResponse(t, reader, 5)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("control serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("control did not exit after shutdown")
	}
	_ = clientConn.Close()
	center.revoked.Store(false)

	keyB, err := base64.StdEncoding.DecodeString(result.DeviceKey)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := device.Unmarshal(keyB)
	if err != nil {
		t.Fatal(err)
	}
	credB, err := base64.StdEncoding.DecodeString(result.Credential)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := devicecred.Decode(credB)
	if err != nil {
		t.Fatal(err)
	}
	eng2, err := engine.New(engine.Settings{SocksListen: "127.0.0.1:0", HTTPListen: "127.0.0.1:0"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer eng2.Shutdown()
	res, err := eng2.Unlock(context.Background(), engine.UnlockParams{
		Center: center.endpoint(), DeviceKey: priv, Credential: cred,
	})
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if res.Status.State != engine.StateOnline || res.Status.SocksAddr == "" || res.Status.HTTPAddr == "" || res.Credential == "" {
		t.Fatalf("unlock result = %+v", res)
	}
	socksEcho(t, res.Status.SocksAddr, host, port)
	httpProxyEcho(t, res.Status.HTTPAddr)
}

func httpProxyEcho(t *testing.T, proxyAddr string) {
	t.Helper()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "http-ok")
	}))
	defer target.Close()
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("http proxy GET: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "http-ok" {
		t.Fatalf("http proxy response = %d %q", resp.StatusCode, body)
	}
}

func socksUDPEcho(t *testing.T, proxyAddr, targetHost string, targetPort uint16) {
	t.Helper()
	ctrl, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer ctrl.Close()
	if _, err := ctrl.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(ctrl, greet[:]); err != nil || greet[1] != 0 {
		t.Fatalf("greeting = %v, %v", greet, err)
	}
	req := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := ctrl.Write(req); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(ctrl, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("udp reply = %v, %v", reply, err)
	}
	bind := &net.UDPAddr{
		IP:   net.IPv4(reply[4], reply[5], reply[6], reply[7]),
		Port: int(binary.BigEndian.Uint16(reply[8:10])),
	}
	udp, err := net.DialUDP("udp", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ip := net.ParseIP(targetHost).To4()
	if ip == nil {
		t.Fatalf("target must be IPv4 in test")
	}
	pkt := []byte{0, 0, 0, 1}
	pkt = append(pkt, ip...)
	pkt = binary.BigEndian.AppendUint16(pkt, targetPort)
	pkt = append(pkt, []byte("dns")...)
	if _, err := udp.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = udp.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if n < 10 || string(buf[10:n]) != "dns" {
		t.Fatalf("udp reply = %q", buf[:n])
	}
}

func socksEcho(t *testing.T, proxyAddr, targetHost string, targetPort uint16) {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[1] != 0 {
		t.Fatalf("greeting = %v, %v", greet, err)
	}
	ip := net.ParseIP(targetHost).To4()
	if ip == nil {
		t.Fatalf("target must be IPv4 in test")
	}
	req := []byte{5, 1, 0, 1}
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, targetPort)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("connect reply = %v, %v", reply, err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}
