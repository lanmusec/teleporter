package overlayapi

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
)

func TestServerOverlayStream(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	serverNode, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(dir, "server.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("server p2p.New: %v", err)
	}
	defer serverNode.Close()
	clientNode, err := p2p.New(p2p.Options{
		IdentityKeyPath: filepath.Join(dir, "client.key"),
		ListenAddrs:     []string{"/ip4/127.0.0.1/udp/0/quic-v1"},
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("client p2p.New: %v", err)
	}
	defer clientNode.Close()

	controller := newTestController(t, "10.240.0.0/16")
	var gatewaySeen atomic.Int32
	server, err := NewServer(ServerOptions{
		Host:       serverNode.Host,
		Controller: controller,
		AuthenticateClient: func(_ context.Context, remote peer.ID, _ *protocol.DeviceAuth, action devicecred.Action) (Identity, error) {
			if action == devicecred.ActionOverlaySync {
				return Identity{}, newError(protocol.OverlayError_CODE_DEVICE_REVOKED, "device revoked")
			}
			return Identity{DeviceID: 42, UserID: 1, PeerID: remote, Networks: []uint64{100}}, nil
		},
		AuthenticateGateway: func(_ context.Context, _ peer.ID, _ *protocol.OverlayGatewayRegisterRequest) error {
			return nil
		},
		ClientNames: func(_ context.Context) (ClientDisplayNames, error) {
			return ClientDisplayNames{
				Gateways: map[string]string{clientNode.Host.ID().String(): "Edge Gateway"},
				Relays:   []DisplayName{{PeerID: serverNode.Host.ID().String(), Name: "Edge Relay"}},
			}, nil
		},
		GatewaySeen: func(_ context.Context, peerID peer.ID) error {
			if peerID != clientNode.Host.ID() {
				t.Errorf("GatewaySeen peer = %s, want %s", peerID, clientNode.Host.ID())
			}
			gatewaySeen.Add(1)
			return nil
		},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	server.Start()
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := clientNode.Host.Connect(ctx, peer.AddrInfo{
		ID:    serverNode.Host.ID(),
		Addrs: serverNode.Host.Addrs(),
	}); err != nil {
		t.Fatalf("connect: %v", err)
	}

	call := func(req *protocol.OverlayRequest) *protocol.OverlayResponse {
		t.Helper()
		stream, err := clientNode.Host.NewStream(ctx, serverNode.Host.ID(), protocol.OverlayID)
		if err != nil {
			t.Fatalf("NewStream: %v", err)
		}
		defer stream.Close()
		_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
		if err := protocol.WriteMsg(stream, req); err != nil {
			t.Fatalf("WriteMsg: %v", err)
		}
		var resp protocol.OverlayResponse
		if err := protocol.ReadMsg(stream, &resp); err != nil {
			t.Fatalf("ReadMsg: %v", err)
		}
		return &resp
	}

	gatewayResp := call(&protocol.OverlayRequest{Kind: &protocol.OverlayRequest_GatewayRegister{
		GatewayRegister: &protocol.OverlayGatewayRegisterRequest{
			PeerId:         []byte(clientNode.Host.ID()),
			NetworkUid:     100,
			Region:         "test",
			RelayAddrs:     []string{"/ip4/127.0.0.1/udp/4002/quic-v1"},
			RealPrefixes:   []string{"192.168.31.0/24"},
			OverlayEnabled: true,
		},
	}})
	if gatewayResp.GetError() != nil {
		t.Fatalf("gateway register error: %v", gatewayResp.GetError())
	}
	registered := gatewayResp.GetGatewayRegister()
	if registered == nil || len(registered.Prefixes) != 1 {
		t.Fatalf("unexpected gateway register response: %+v", gatewayResp)
	}
	if got := gatewaySeen.Load(); got != 1 {
		t.Fatalf("GatewaySeen after register = %d, want 1", got)
	}

	gatewaySyncResp := call(&protocol.OverlayRequest{Kind: &protocol.OverlayRequest_GatewaySync{
		GatewaySync: &protocol.OverlayGatewaySyncRequest{
			PeerId:     []byte(clientNode.Host.ID()),
			NetworkUid: 100,
		},
	}})
	if gatewaySyncResp.GetError() != nil {
		t.Fatalf("gateway sync error: %v", gatewaySyncResp.GetError())
	}
	if got := gatewaySeen.Load(); got != 2 {
		t.Fatalf("GatewaySeen after sync = %d, want 2", got)
	}

	joinResp := call(&protocol.OverlayRequest{Kind: &protocol.OverlayRequest_Join{
		Join: &protocol.OverlayJoinRequest{Networks: []uint64{100}},
	}})
	if joinResp.GetError() != nil {
		t.Fatalf("join error: %v", joinResp.GetError())
	}
	joined := joinResp.GetJoin()
	if joined == nil || joined.VirtualIp == "" || len(joined.Routes) != 1 {
		t.Fatalf("unexpected join response: %+v", joinResp)
	}
	if string(joined.Gateways[0].PeerId) != string([]byte(clientNode.Host.ID())) {
		t.Fatal("join gateway peer does not match registration")
	}
	if joined.Gateways[0].GetDisplayName() != "Edge Gateway" ||
		joined.Routes[0].GetCandidates()[0].GetDisplayName() != "Edge Gateway" {
		t.Fatalf("join gateway display name missing: %+v", joined)
	}
	if len(joined.Relays) != 1 || peer.ID(joined.Relays[0].GetPeerId()).String() != serverNode.Host.ID().String() ||
		joined.Relays[0].GetDisplayName() != "Edge Relay" {
		t.Fatalf("join relay display names = %+v", joined.Relays)
	}

	syncResp := call(&protocol.OverlayRequest{Kind: &protocol.OverlayRequest_Sync{
		Sync: &protocol.OverlaySyncRequest{},
	}})
	if syncResp.GetError().GetCode() != protocol.OverlayError_CODE_DEVICE_REVOKED {
		t.Fatalf("sync error code = %v, want DEVICE_REVOKED", syncResp.GetError())
	}
}

func TestNewServerValidation(t *testing.T) {
	if _, err := NewServer(ServerOptions{}); err == nil {
		t.Fatal("NewServer accepted empty options")
	}
}
