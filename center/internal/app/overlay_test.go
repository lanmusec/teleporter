package app

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/clientapi"
	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
	protocol "github.com/lanmusec/teleporter/proto"
)

func testPeerID(t *testing.T) peer.ID {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateEd25519Key: %v", err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatalf("IDFromPrivateKey: %v", err)
	}
	return id
}

func TestOverlayGatewayAuth(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	gateway := testPeerID(t)
	other := testPeerID(t)
	if _, err := st.PutNode(ctx, store.Node{
		PeerID:     gateway.String(),
		NetworkUID: 100,
		LastSeen:   time.Now(),
	}); err != nil {
		t.Fatalf("PutNode: %v", err)
	}
	auth := overlayGatewayAuth(st)

	if err := auth(ctx, gateway, &protocol.OverlayGatewayRegisterRequest{NetworkUid: 100}); err != nil {
		t.Fatalf("registered gateway rejected: %v", err)
	}

	err := auth(ctx, other, &protocol.OverlayGatewayRegisterRequest{NetworkUid: 100})
	var overlayErr *overlayapi.Error
	if !errors.As(err, &overlayErr) || overlayErr.Code != protocol.OverlayError_CODE_UNAUTHENTICATED {
		t.Fatalf("unknown gateway error = %v, want UNAUTHENTICATED", err)
	}

	err = auth(ctx, gateway, &protocol.OverlayGatewayRegisterRequest{NetworkUid: 101})
	if !errors.As(err, &overlayErr) || overlayErr.Code != protocol.OverlayError_CODE_NETWORK_FORBIDDEN {
		t.Fatalf("wrong-network gateway error = %v, want NETWORK_FORBIDDEN", err)
	}
}

func TestOverlayAuthErrorMapping(t *testing.T) {
	cases := []struct {
		client protocol.ClientError_Code
		want   protocol.OverlayError_Code
	}{
		{protocol.ClientError_CODE_CREDENTIAL_EXPIRED, protocol.OverlayError_CODE_CREDENTIAL_EXPIRED},
		{protocol.ClientError_CODE_DEVICE_REVOKED, protocol.OverlayError_CODE_DEVICE_REVOKED},
		{protocol.ClientError_CODE_INTERNAL, protocol.OverlayError_CODE_INTERNAL},
		{protocol.ClientError_CODE_UNAUTHORIZED, protocol.OverlayError_CODE_UNAUTHENTICATED},
	}
	for _, tc := range cases {
		err := overlayAuthError(&clientapi.AuthError{Code: tc.client, Message: "test"})
		var overlayErr *overlayapi.Error
		if !errors.As(err, &overlayErr) {
			t.Fatalf("%v: error is not overlayapi.Error: %v", tc.client, err)
		}
		if overlayErr.Code != tc.want {
			t.Fatalf("%v: code = %v, want %v", tc.client, overlayErr.Code, tc.want)
		}
	}
}

func TestNewOverlayPoolsDefaults(t *testing.T) {
	pools, err := newOverlayPools(OverlayConfig{})
	if err != nil {
		t.Fatalf("default pools: %v", err)
	}
	if pools.Overlay().String() != "10.240.0.0/12" ||
		pools.Clients().String() != "10.240.0.0/16" ||
		pools.Networks().String() != "10.241.0.0/16" {
		t.Fatalf("unexpected default pools: %s %s %s",
			pools.Overlay(), pools.Clients(), pools.Networks())
	}
	if _, err := newOverlayPools(OverlayConfig{Pool: "not-a-prefix"}); err == nil {
		t.Fatal("invalid overlay pool was accepted")
	}
}
