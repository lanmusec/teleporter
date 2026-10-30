package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/proto"
)

func newEnrollmentTestServer(t *testing.T) (*Server, *store.Mem, store.Network) {
	t.Helper()
	st := store.NewMem()
	ctx := context.Background()
	userID, err := st.CreateUser(ctx, store.User{Username: "owner", PasswordHash: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-a", Name: "Net A", OwnerUserID: userID}); err != nil {
		t.Fatal(err)
	}
	netA, err := st.GetNetworkByID(ctx, "net-a")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Server{store: st, log: log}, st, netA
}

func mustCreateTestInvite(t *testing.T, st *store.Mem, networkUID uint64, secret string) store.GatewayInvite {
	t.Helper()
	sum := sha256.Sum256([]byte(secret))
	inv := store.GatewayInvite{
		ID:         "inv-" + hex.EncodeToString(sum[:8]),
		NetworkUID: networkUID,
		ExpiresAt:  time.Now().Add(store.GatewayInviteTTL),
		CreatedAt:  time.Now(),
	}
	if err := st.CreateGatewayInvite(context.Background(), inv, sum[:]); err != nil {
		t.Fatal(err)
	}
	return inv
}

func enrollmentErrorCode(resp *protocol.Response) string {
	if e := resp.GetError(); e != nil {
		return e.Code
	}
	return ""
}

func TestResolveEnrollmentInviteLifecycle(t *testing.T) {
	ctx := context.Background()
	s, st, netA := newEnrollmentTestServer(t)
	remote := peer.ID("peer-new")
	secret := "tp-enr-lifecycle"
	inv := mustCreateTestInvite(t, st, netA.UID, secret)

	// No invite and no known peer: reject.
	if _, resp := s.resolveEnrollment(ctx, remote, ""); enrollmentErrorCode(resp) != "not_enrolled" {
		t.Fatalf("no invite response = %v, want not_enrolled", resp)
	}

	uid, resp := s.resolveEnrollment(ctx, remote, secret)
	if resp != nil || uid != netA.UID {
		t.Fatalf("redeem = %d %v, want network %d", uid, resp, netA.UID)
	}
	known, err := st.GetKnownPeer(ctx, remote.String())
	if err != nil || known.NetworkUID != netA.UID {
		t.Fatalf("known peer = %+v, %v", known, err)
	}
	if invites, _ := st.ListGatewayInvites(ctx, netA.UID, time.Now()); len(invites) != 0 {
		t.Fatalf("invite remains after redemption: %+v", invites)
	}

	// Second use of the same invite: token_invalid.
	if _, resp := s.resolveEnrollment(ctx, peer.ID("peer-other"), secret); enrollmentErrorCode(resp) != "token_invalid" {
		t.Fatalf("replay response = %v, want token_invalid", resp)
	}

	// An enrolled PeerID re-registers without an invite: succeeds; with another network's invite: no rebind and the invite is kept.
	if uid, resp := s.resolveEnrollment(ctx, remote, ""); resp != nil || uid != netA.UID {
		t.Fatalf("known peer re-register = %d %v", uid, resp)
	}
	if err := st.CreateNetwork(ctx, store.Network{ID: "net-b", Name: "Net B", OwnerUserID: knownUserID(t, st)}); err != nil {
		t.Fatal(err)
	}
	netB, err := st.GetNetworkByID(ctx, "net-b")
	if err != nil {
		t.Fatal(err)
	}
	otherSecret := "tp-enr-other-network"
	otherInv := mustCreateTestInvite(t, st, netB.UID, otherSecret)
	if uid, resp := s.resolveEnrollment(ctx, remote, otherSecret); resp != nil || uid != netA.UID {
		t.Fatalf("known peer with other network invite = %d %v, want %d", uid, resp, netA.UID)
	}
	if invites, _ := st.ListGatewayInvites(ctx, netB.UID, time.Now()); len(invites) != 1 || invites[0].ID != otherInv.ID {
		t.Fatalf("other-network invite consumed: %+v", invites)
	}

	// After a store reload (a new Server over the same underlying storage), invite-free registration still works.
	s2 := &Server{store: st, log: s.log}
	if uid, resp := s2.resolveEnrollment(ctx, remote, ""); resp != nil || uid != netA.UID {
		t.Fatalf("re-register after reload = %d %v", uid, resp)
	}

	// The redemption audit contains invite/peer/network but not the plaintext or hash.
	events, err := st.ListAuditRange(ctx, store.AuditRangeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var redeem *store.AuditEvent
	for i := range events {
		if events[i].Action == "gateway_invite.redeem" {
			redeem = &events[i]
			break
		}
	}
	if redeem == nil {
		t.Fatal("missing gateway_invite.redeem audit")
	}
	if redeem.Target != "gateway_invite:"+inv.ID {
		t.Fatalf("audit target = %q", redeem.Target)
	}
	if redeem.Detail["peer_id"] != remote.String() || redeem.Detail["network"] != netA.ID {
		t.Fatalf("audit detail = %v", redeem.Detail)
	}
	raw, _ := json.Marshal(redeem.Detail)
	sum := sha256.Sum256([]byte(secret))
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), hex.EncodeToString(sum[:])) {
		t.Fatalf("audit leaked invite secret: %s", raw)
	}
}

func TestResolveEnrollmentExpiredInvite(t *testing.T) {
	ctx := context.Background()
	s, st, netA := newEnrollmentTestServer(t)
	secret := "tp-enr-expired"
	sum := sha256.Sum256([]byte(secret))
	inv := store.GatewayInvite{
		ID:         "inv-expired",
		NetworkUID: netA.UID,
		ExpiresAt:  time.Now().Add(-time.Minute),
		CreatedAt:  time.Now().Add(-store.GatewayInviteTTL),
	}
	if err := st.CreateGatewayInvite(ctx, inv, sum[:]); err != nil {
		t.Fatal(err)
	}
	if _, resp := s.resolveEnrollment(ctx, peer.ID("peer-expired"), secret); enrollmentErrorCode(resp) != "token_expired" {
		t.Fatalf("expired response = %v, want token_expired", resp)
	}
}

// raceEnrollmentStore simulates the race where known_peers is taken by another network after the check.
type raceEnrollmentStore struct {
	store.Store
	redeemErr error
}

func (s *raceEnrollmentStore) GetKnownPeer(context.Context, string) (store.KnownPeer, error) {
	return store.KnownPeer{}, store.ErrNotFound
}

func (s *raceEnrollmentStore) RedeemGatewayInvite(context.Context, []byte, string, time.Time) (store.GatewayInviteRedemption, error) {
	return store.GatewayInviteRedemption{}, s.redeemErr
}

func TestResolveEnrollmentRaceMapsToTokenInvalid(t *testing.T) {
	base := store.NewMem()
	s := &Server{
		store: &raceEnrollmentStore{Store: base, redeemErr: store.ErrPeerEnrolledElsewhere},
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	_, resp := s.resolveEnrollment(context.Background(), peer.ID("peer-race"), "tp-enr-race")
	if enrollmentErrorCode(resp) != "token_invalid" {
		t.Fatalf("race response = %v, want token_invalid", resp)
	}
}

func TestResolveEnrollmentNameConflictMapsToTokenInvalid(t *testing.T) {
	base := store.NewMem()
	s := &Server{
		store: &raceEnrollmentStore{Store: base, redeemErr: store.ErrNameConflict},
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	_, resp := s.resolveEnrollment(context.Background(), peer.ID("peer-name"), "tp-enr-name")
	if enrollmentErrorCode(resp) != "token_invalid" {
		t.Fatalf("name conflict response = %v, want token_invalid", resp)
	}
	if msg := resp.GetError().GetMessage(); !strings.Contains(msg, "rename the invite") {
		t.Fatalf("name conflict message = %q", msg)
	}
}

func TestResolveEnrollmentInternalError(t *testing.T) {
	base := store.NewMem()
	s := &Server{
		store: &raceEnrollmentStore{Store: base, redeemErr: errors.New("db down")},
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	_, resp := s.resolveEnrollment(context.Background(), peer.ID("peer-err"), "tp-enr-err")
	if enrollmentErrorCode(resp) != "internal" {
		t.Fatalf("internal response = %v, want internal", resp)
	}
}

func knownUserID(t *testing.T, st *store.Mem) uint64 {
	t.Helper()
	u, err := st.GetUserByUsername(context.Background(), "owner")
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}
