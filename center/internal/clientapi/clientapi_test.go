package clientapi

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/crypto/bcrypt"

	"github.com/lanmusec/teleporter/center/internal/sharedstate"
	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
)

type env struct {
	server     *Server
	store      *store.Mem
	center     *p2p.Node
	userID     uint64
	network    store.Network
	devicePriv crypto.PrivKey
	deviceID   peer.ID
	password   string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st := store.NewMem()

	centerPriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	center, err := p2p.New(p2p.Options{
		IdentityKey: centerPriv,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("center host: %v", err)
	}
	t.Cleanup(func() { center.Close() })

	password := "correct horse battery staple"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := st.CreateUser(ctx, store.User{Username: "alice", PasswordHash: string(hash), Role: store.UserRoleUser})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-a", Name: "Network A", OwnerUserID: userID}); err != nil {
		t.Fatal(err)
	}
	network, err := st.GetNetworkByID(ctx, "net-a")
	if err != nil {
		t.Fatal(err)
	}

	devicePriv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceID, err := peer.IDFromPrivateKey(devicePriv)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Host:    center.Host,
		Store:   st,
		Limiter: sharedstate.NewMemoryLimiter(),
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("clientapi: %v", err)
	}
	return &env{server: srv, store: st, center: center, userID: userID, network: network, devicePriv: devicePriv, deviceID: deviceID, password: password}
}

func mustPeer(t *testing.T) peer.ID {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *env) enroll(t *testing.T) *protocol.EnrollResponse {
	t.Helper()
	devicePub := e.devicePriv.GetPublic()
	pubB, err := crypto.MarshalPublicKey(devicePub)
	if err != nil {
		t.Fatal(err)
	}
	resp := e.server.dispatch(context.Background(), e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Enroll{Enroll: &protocol.EnrollRequest{
			Username:        "alice",
			Password:        e.password,
			DeviceName:      "laptop",
			Platform:        "linux",
			PeerId:          []byte(e.deviceID),
			DevicePublicKey: pubB,
		}},
	})
	if err := resp.GetError(); err != nil {
		t.Fatalf("enroll error: %v", err)
	}
	return resp.GetEnroll()
}

func (e *env) auth(t *testing.T, cred *protocol.DeviceCredential, action devicecred.Action) *protocol.DeviceAuth {
	t.Helper()
	ts := time.Now().Unix()
	sig, err := devicecred.SignAuth(e.devicePriv, cred, action, e.center.Host.ID().String(), ts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := devicecred.Encode(cred)
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.DeviceAuth{Credential: raw, Timestamp: ts, Signature: sig}
}

func TestEnrollRefreshDiscover(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	enrolled := e.enroll(t)

	centerPub, err := e.center.Host.ID().ExtractPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := devicecred.VerifyForPeer(centerPub, enrolled.Credential, e.deviceID, time.Now()); err != nil {
		t.Fatalf("verify credential: %v", err)
	}
	if len(enrolled.Networks) != 1 || enrolled.Networks[0].Uid != e.network.UID {
		t.Fatalf("networks = %+v", enrolled.Networks)
	}
	if len(enrolled.CenterPublicKey) == 0 || enrolled.RenewIntervalSec == 0 {
		t.Fatalf("enrollment metadata = %+v", enrolled)
	}

	refresh := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Refresh{Refresh: &protocol.RefreshRequest{
			Auth: e.auth(t, enrolled.Credential, devicecred.ActionRefresh),
		}},
	})
	if err := refresh.GetError(); err != nil {
		t.Fatalf("refresh error: %v", err)
	}
	if refresh.GetRefresh().Credential.ExpiresAt < enrolled.Credential.ExpiresAt {
		t.Fatal("refresh did not extend expiry")
	}

	discover := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Discover{Discover: &protocol.DiscoverRequest{
			Auth: e.auth(t, refresh.GetRefresh().Credential, devicecred.ActionDiscover),
		}},
	})
	if err := discover.GetError(); err != nil {
		t.Fatalf("discover error: %v", err)
	}
	if len(discover.GetDiscover().Networks) != 1 {
		t.Fatalf("discover = %+v", discover.GetDiscover())
	}
}

func TestEnrollInvalidPassword(t *testing.T) {
	e := newEnv(t)
	devicePub := e.devicePriv.GetPublic()
	pubB, _ := crypto.MarshalPublicKey(devicePub)
	resp := e.server.dispatch(context.Background(), e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Enroll{Enroll: &protocol.EnrollRequest{
			Username: "alice", Password: "wrong", DeviceName: "laptop", Platform: "linux",
			PeerId: []byte(e.deviceID), DevicePublicKey: pubB,
		}},
	})
	if got := resp.GetError().GetCode(); got != protocol.ClientError_CODE_INVALID_CREDENTIALS {
		t.Fatalf("code = %v, want invalid credentials", got)
	}
}

func TestEnrollRejectsPeerMismatch(t *testing.T) {
	e := newEnv(t)
	other := mustPeer(t)
	devicePub := e.devicePriv.GetPublic()
	pubB, _ := crypto.MarshalPublicKey(devicePub)
	resp := e.server.dispatch(context.Background(), other, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Enroll{Enroll: &protocol.EnrollRequest{
			Username: "alice", Password: e.password, DeviceName: "laptop", Platform: "linux",
			PeerId: []byte(e.deviceID), DevicePublicKey: pubB,
		}},
	})
	if got := resp.GetError().GetCode(); got != protocol.ClientError_CODE_INVALID_REQUEST {
		t.Fatalf("code = %v, want invalid request", got)
	}
}

func TestEnrollReusesDeviceRow(t *testing.T) {
	e := newEnv(t)
	first := e.enroll(t).Credential
	second := e.enroll(t).Credential
	if first.DeviceId != second.DeviceId {
		t.Fatalf("device id = %d then %d, want stable row", first.DeviceId, second.DeviceId)
	}
	devices, err := e.store.ListClientDevicesByUser(context.Background(), e.userID)
	if err != nil || len(devices) != 1 || devices[0].ID != first.DeviceId {
		t.Fatalf("ListClientDevicesByUser = %+v, %v", devices, err)
	}
}

func TestEnrollSamePeerDifferentUsers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	aliceCred := e.enroll(t).Credential

	hash, err := bcrypt.GenerateFromPassword([]byte("bob password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := e.store.CreateUser(ctx, store.User{Username: "bob", PasswordHash: string(hash), Role: store.UserRoleUser})
	if err != nil {
		t.Fatal(err)
	}
	devicePub := e.devicePriv.GetPublic()
	pubB, err := crypto.MarshalPublicKey(devicePub)
	if err != nil {
		t.Fatal(err)
	}
	resp := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Enroll{Enroll: &protocol.EnrollRequest{
			Username: "bob", Password: "bob password", DeviceName: "bob-laptop", Platform: "linux",
			PeerId: []byte(e.deviceID), DevicePublicKey: pubB,
		}},
	})
	if err := resp.GetError(); err != nil {
		t.Fatalf("bob enroll error: %v", err)
	}
	bobCred := resp.GetEnroll().Credential
	if bobCred.DeviceId == aliceCred.DeviceId {
		t.Fatalf("device id = %d, want a distinct row per user", bobCred.DeviceId)
	}
	aliceDevice, err := e.store.GetClientDeviceByUserPeer(ctx, e.userID, e.deviceID.String())
	if err != nil || aliceDevice.ID != aliceCred.DeviceId || aliceDevice.UserID != e.userID {
		t.Fatalf("alice device = %+v, %v", aliceDevice, err)
	}
	bobDevice, err := e.store.GetClientDeviceByUserPeer(ctx, bobID, e.deviceID.String())
	if err != nil || bobDevice.ID != bobCred.DeviceId || bobDevice.UserID != bobID {
		t.Fatalf("bob device = %+v, %v", bobDevice, err)
	}
}

func TestRefreshRevokedDevice(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	cred := e.enroll(t).Credential
	if _, err := e.store.RevokeClientDevice(ctx, cred.DeviceId); err != nil {
		t.Fatal(err)
	}
	resp := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Refresh{Refresh: &protocol.RefreshRequest{
			Auth: e.auth(t, cred, devicecred.ActionRefresh),
		}},
	})
	if got := resp.GetError().GetCode(); got != protocol.ClientError_CODE_DEVICE_REVOKED {
		t.Fatalf("code = %v, want device revoked", got)
	}
}

func TestRefreshRejectsWrongAction(t *testing.T) {
	e := newEnv(t)
	cred := e.enroll(t).Credential
	// Disguise a discover signature as refresh.
	resp := e.server.dispatch(context.Background(), e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Refresh{Refresh: &protocol.RefreshRequest{
			Auth: e.auth(t, cred, devicecred.ActionDiscover),
		}},
	})
	if got := resp.GetError().GetCode(); got != protocol.ClientError_CODE_UNAUTHORIZED {
		t.Fatalf("code = %v, want unauthorized", got)
	}
}

func TestRefreshDisabledUser(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	cred := e.enroll(t).Credential
	if err := e.store.SetUserDisabled(ctx, e.userID, true); err != nil {
		t.Fatal(err)
	}
	resp := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Refresh{Refresh: &protocol.RefreshRequest{
			Auth: e.auth(t, cred, devicecred.ActionRefresh),
		}},
	})
	if got := resp.GetError().GetCode(); got != protocol.ClientError_CODE_UNAUTHORIZED {
		t.Fatalf("code = %v, want unauthorized", got)
	}
}

func TestRefreshReflectsNewMembership(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	cred := e.enroll(t).Credential
	otherOwner, err := e.store.CreateUser(ctx, store.User{Username: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.CreateNetwork(ctx, store.Network{ID: "net-b", OwnerUserID: otherOwner}); err != nil {
		t.Fatal(err)
	}
	netB, err := e.store.GetNetworkByID(ctx, "net-b")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.AddNetworkMember(ctx, netB.UID, e.userID, otherOwner); err != nil {
		t.Fatal(err)
	}
	resp := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Refresh{Refresh: &protocol.RefreshRequest{
			Auth: e.auth(t, cred, devicecred.ActionRefresh),
		}},
	})
	if err := resp.GetError(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(resp.GetRefresh().Networks) != 2 {
		t.Fatalf("networks = %+v, want 2", resp.GetRefresh().Networks)
	}
	if len(resp.GetRefresh().Credential.Networks) != 2 {
		t.Fatalf("credential networks = %v, want 2", resp.GetRefresh().Credential.Networks)
	}
}

func TestEnrollRejectsMustChangePassword(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if err := e.store.SetUserMustChangePassword(ctx, e.userID, true); err != nil {
		t.Fatal(err)
	}
	devicePub := e.devicePriv.GetPublic()
	pubB, _ := crypto.MarshalPublicKey(devicePub)
	resp := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Enroll{Enroll: &protocol.EnrollRequest{
			Username: "alice", Password: e.password, DeviceName: "laptop", Platform: "linux",
			PeerId: []byte(e.deviceID), DevicePublicKey: pubB,
		}},
	})
	if got := resp.GetError().GetCode(); got != protocol.ClientError_CODE_PASSWORD_CHANGE_REQUIRED {
		t.Fatalf("code = %v, want password change required", got)
	}
}

func TestRefreshAfterMemberRemoval(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	ownerB, err := e.store.CreateUser(ctx, store.User{Username: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.CreateNetwork(ctx, store.Network{ID: "net-b", OwnerUserID: ownerB}); err != nil {
		t.Fatal(err)
	}
	netB, err := e.store.GetNetworkByID(ctx, "net-b")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.AddNetworkMember(ctx, netB.UID, e.userID, ownerB); err != nil {
		t.Fatal(err)
	}
	cred := e.enroll(t).Credential
	if len(cred.Networks) != 2 {
		t.Fatalf("initial networks = %v, want 2", cred.Networks)
	}
	if err := e.store.RemoveNetworkMember(ctx, netB.UID, e.userID); err != nil {
		t.Fatal(err)
	}
	resp := e.server.dispatch(ctx, e.deviceID, &protocol.ClientRequest{
		Kind: &protocol.ClientRequest_Refresh{Refresh: &protocol.RefreshRequest{
			Auth: e.auth(t, cred, devicecred.ActionRefresh),
		}},
	})
	if err := resp.GetError(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	next := resp.GetRefresh()
	if len(next.Networks) != 1 || next.Networks[0].Uid != e.network.UID {
		t.Fatalf("networks after removal = %+v", next.Networks)
	}
	if len(next.Credential.Networks) != 1 || next.Credential.Networks[0] != e.network.UID {
		t.Fatalf("credential networks after removal = %v", next.Credential.Networks)
	}
}
