package gateway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/lanmusec/teleporter/center/registrytest"
	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/proxyacl"
	"github.com/lanmusec/teleporter/shared/proxyproto"
	"github.com/lanmusec/teleporter/shared/regclient"
)

func waitForProxy(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(msg)
}

func TestProxyCenterGatewayIntegration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	st := registrytest.NewMemStore()
	owner, err := st.CreateUser(ctx, registrytest.User{Username: "owner", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, registrytest.Network{ID: "net-int", Name: "Integration", OwnerUserID: owner}); err != nil {
		t.Fatal(err)
	}
	netw, err := st.GetNetworkByID(ctx, "net-int")
	if err != nil {
		t.Fatal(err)
	}
	tokenPlain := "tp-enr-proxy-int"
	sum := sha256.Sum256([]byte(tokenPlain))
	if err := st.CreateToken(ctx, registrytest.Token{
		ID: "tok-int", NetworkUID: netw.UID, ExpiresAt: time.Now().Add(time.Hour), UsesLeft: 1, CreatedAt: time.Now(),
	}, sum[:]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PutProxyACL(ctx, proxyacl.Rule{
		NetworkUID: netw.UID, DestCIDR: "127.0.0.1/32", Protocol: proxyacl.ProtocolTCP,
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	centerKey, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	centerNode, err := p2p.New(p2p.Options{
		IdentityKey: centerKey,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Logger:      logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer centerNode.Close()
	srv, err := registrytest.NewServer(registrytest.Options{
		Host: centerNode.Host, Store: st, TTL: time.Minute, Log: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	go srv.Run(ctx)
	endpoint := centerNode.Host.Addrs()[0].String() + "/p2p/" + centerNode.Host.ID().String()

	gwKey, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gwNode, err := p2p.New(p2p.Options{
		IdentityKey: gwKey,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Logger:      logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gwNode.Close()
	client, err := regclient.New(gwNode.Host, []string{endpoint}, 200*time.Millisecond, logger)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = client.Run(ctx, regclient.Params{
			EnrollToken: tokenPlain,
			EgressCIDRs: []string{"127.0.0.1/32"},
			Version:     "test",
		})
	}()
	waitForProxy(t, 10*time.Second, func() bool {
		s := client.State()
		return s != nil && s.NetworkUID == netw.UID && len(s.CenterPublicKey) > 0
	}, "gateway did not register and sync state")

	cfg := DefaultConfig()
	proxy := newProxyServer(gwNode.Host, client, cfg, logger, newProxyMetrics(nil))
	proxy.isDangerous = func(net.IP) bool { return false }
	proxy.Start()

	devKey, _, err := libp2pcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := p2p.New(p2p.Options{IdentityKey: devKey, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	connCtx, connCancel := context.WithTimeout(ctx, 10*time.Second)
	defer connCancel()
	if err := pc.Host.Connect(connCtx, peerAddrInfo(gwNode)); err != nil {
		t.Fatal(err)
	}
	device, err := st.CreateClientDevice(ctx, registrytest.ClientDevice{
		UserID: owner, PeerID: pc.Host.ID().String(), Name: "pc", Platform: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	state := client.State()
	cred, err := devicecred.Issue(centerKey, device.ID, owner, pc.Host.ID(), []uint64{netw.UID}, state.Revision, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	connect := func() (network.Stream, error) {
		sctx, scancel := context.WithTimeout(ctx, 10*time.Second)
		defer scancel()
		stream, err := pc.Host.NewStream(sctx, gwNode.Host.ID(), libp2pprotocol.ID(protocol.ProxyID))
		if err != nil {
			return nil, err
		}
		ts := time.Now().Unix()
		sig, err := devicecred.SignAuth(devKey, cred, devicecred.ActionProxy, gwNode.Host.ID().String(), ts)
		if err != nil {
			stream.Close()
			return nil, err
		}
		raw, err := devicecred.Encode(cred)
		if err != nil {
			stream.Close()
			return nil, err
		}
		if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
			Kind: &protocol.ClientMessage_Auth{Auth: &protocol.AuthRequest{
				Credential: raw, Network: netw.UID, Timestamp: ts, Signature: sig,
			}},
		}); err != nil {
			stream.Close()
			return nil, err
		}
		resp, err := proxyproto.ReadServer(stream)
		if err != nil {
			stream.Close()
			return nil, err
		}
		if e := resp.GetError(); e != nil {
			stream.Close()
			return nil, fmt.Errorf("proxy error %v: %s", e.GetCode(), e.GetMessage())
		}
		return stream, nil
	}

	host, port := tcpEcho(t)
	stream, err := connect()
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	if err := proxyproto.WriteClient(stream, &protocol.ClientMessage{
		Kind: &protocol.ClientMessage_Connect{Connect: &protocol.ConnectRequest{Host: host, Port: port}},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := proxyproto.ReadServer(stream)
	if err != nil || resp.GetConnect() == nil {
		t.Fatalf("connect = %+v, %v", resp, err)
	}
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	stream.Close()

	// 设备吊销经 Sync 下发后，新连接应被拒绝。
	if _, err := st.RevokeClientDevice(ctx, device.ID); err != nil {
		t.Fatal(err)
	}
	waitForProxy(t, 10*time.Second, func() bool {
		s := client.State()
		return s != nil && s.Revocations != nil && s.Revocations.Epoch == 1
	}, "revocation not synced")
	if _, err := connect(); err == nil || err.Error() == "" {
		t.Fatalf("revoked device connect = %v, want proxy error", err)
	}
}

// peerAddrInfo 缩短测试中的 peer.AddrInfo 构造。
func peerAddrInfo(n *p2p.Node) peer.AddrInfo {
	return peer.AddrInfo{ID: n.Host.ID(), Addrs: n.Host.Addrs()}
}
