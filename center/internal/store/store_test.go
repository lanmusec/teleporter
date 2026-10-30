package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// compactJSON is used to compare overlay snapshots: Postgres JSONB normalizes to
// text with spaces while the in-memory implementation keeps the raw bytes; only
// semantic equality matters.
func compactJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatalf("compact JSON %q: %v", raw, err)
	}
	return buf.String()
}

// mustCreateUser creates a user and returns the ID (an empty role defaults to user in the store).
func mustCreateUser(t *testing.T, s Store, username, role string) uint64 {
	t.Helper()
	id, err := s.CreateUser(context.Background(), User{Username: username, Role: role, PasswordHash: "hash-" + username})
	if err != nil || id == 0 {
		t.Fatalf("CreateUser(%s) = %d, %v", username, id, err)
	}
	return id
}

// mustCreateNetwork creates a network and returns the persisted record.
func mustCreateNetwork(t *testing.T, s Store, id string, owner uint64) Network {
	t.Helper()
	ctx := context.Background()
	if err := s.CreateNetwork(ctx, Network{ID: id, Name: id, OwnerUserID: owner}); err != nil {
		t.Fatalf("CreateNetwork(%s): %v", id, err)
	}
	n, err := s.GetNetworkByID(ctx, id)
	if err != nil {
		t.Fatalf("GetNetworkByID(%s): %v", id, err)
	}
	return n
}

// testStoreBehavior is the conformance test shared by all Store implementations.
func testStoreBehavior(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	if _, err := s.GetNode(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNode(absent) err = %v, want ErrNotFound", err)
	}
	if _, _, err := s.LoadOverlayState(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadOverlayState(absent) err = %v, want ErrNotFound", err)
	}
	overlayState := []byte(`{"version":1}`)
	if err := s.SaveOverlayState(ctx, 7, overlayState); err != nil {
		t.Fatalf("SaveOverlayState: %v", err)
	}
	overlayState[0] = 'x'
	revision, loaded, err := s.LoadOverlayState(ctx)
	if err != nil || revision != 7 || compactJSON(t, loaded) != `{"version":1}` {
		t.Fatalf("LoadOverlayState = %d %s %v", revision, loaded, err)
	}
	if err := s.SaveOverlayState(ctx, 8, []byte(`{"version":1,"revision":8}`)); err != nil {
		t.Fatalf("upsert overlay state: %v", err)
	}
	if revision, loaded, err = s.LoadOverlayState(ctx); err != nil || revision != 8 || compactJSON(t, loaded) != `{"version":1,"revision":8}` {
		t.Fatalf("updated overlay state = %d %s %v", revision, loaded, err)
	}

	// —— Users ——
	adminID := mustCreateUser(t, s, "admin", UserRoleAdmin)
	aliceID := mustCreateUser(t, s, "alice", "")
	bobID := mustCreateUser(t, s, "bob", UserRoleUser)
	carolID := mustCreateUser(t, s, "carol", "")

	if _, err := s.CreateUser(ctx, User{Username: "admin"}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateUser(dup username) err = %v, want ErrExists", err)
	}
	if _, err := s.CreateUser(ctx, User{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateUser(empty username) err = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.CreateUser(ctx, User{Username: "badrole", Role: "owner"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateUser(bad role) err = %v, want ErrInvalidArgument", err)
	}
	alice, err := s.GetUserByID(ctx, aliceID)
	if err != nil || alice.Username != "alice" || alice.Role != UserRoleUser || alice.PasswordHash != "hash-alice" || alice.Disabled {
		t.Fatalf("GetUserByID = %+v, %v", alice, err)
	}
	if u, err := s.GetUserByUsername(ctx, "alice"); err != nil || u.ID != aliceID {
		t.Fatalf("GetUserByUsername = %+v, %v", u, err)
	}
	if _, err := s.GetUserByUsername(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserByUsername(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.SetUserPasswordHash(ctx, aliceID, "hash-a2"); err != nil {
		t.Fatalf("SetUserPasswordHash: %v", err)
	}
	if err := s.SetUserMustChangePassword(ctx, aliceID, true); err != nil {
		t.Fatalf("SetUserMustChangePassword: %v", err)
	}
	loginAt := now.Add(time.Minute)
	if err := s.TouchUserLogin(ctx, aliceID, loginAt); err != nil {
		t.Fatalf("TouchUserLogin: %v", err)
	}
	alice, _ = s.GetUserByID(ctx, aliceID)
	if alice.PasswordHash != "hash-a2" || !alice.MustChangePassword || !alice.LastLoginAt.Equal(loginAt) {
		t.Fatalf("user setters = %+v", alice)
	}
	if users, err := s.ListUsers(ctx); err != nil || len(users) != 4 {
		t.Fatalf("ListUsers = %+v, %v", users, err)
	}
	if err := s.SetUserMustChangePassword(ctx, 9999, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserMustChangePassword(absent) err = %v, want ErrNotFound", err)
	}

	// —— last-admin invariant ——
	if n, err := s.CountEnabledAdmins(ctx); err != nil || n != 1 {
		t.Fatalf("CountEnabledAdmins = %d, %v, want 1", n, err)
	}
	if err := s.SetUserRole(ctx, adminID, UserRoleUser); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demote last admin err = %v, want ErrLastAdmin", err)
	}
	if err := s.SetUserDisabled(ctx, adminID, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable last admin err = %v, want ErrLastAdmin", err)
	}
	if err := s.SetUserRole(ctx, aliceID, UserRoleAdmin); err != nil {
		t.Fatalf("promote alice: %v", err)
	}
	if err := s.SetUserRole(ctx, adminID, UserRoleUser); err != nil {
		t.Fatalf("demote admin with second admin: %v", err)
	}
	if n, _ := s.CountEnabledAdmins(ctx); n != 1 {
		t.Fatalf("enabled admins = %d, want 1", n)
	}
	if err := s.SetUserRole(ctx, carolID, UserRoleAdmin); err != nil {
		t.Fatalf("promote carol: %v", err)
	}
	if err := s.SetUserDisabled(ctx, aliceID, true); err != nil {
		t.Fatalf("disable alice with carol admin: %v", err)
	}
	if n, _ := s.CountEnabledAdmins(ctx); n != 1 {
		t.Fatalf("enabled admins after disable = %d, want 1", n)
	}
	if err := s.SetUserDisabled(ctx, aliceID, false); err != nil {
		t.Fatalf("re-enable alice: %v", err)
	}
	if err := s.SetUserDisabled(ctx, carolID, true); err != nil {
		t.Fatalf("disable carol: %v", err)
	}
	if err := s.SetUserRole(ctx, bobID, UserRoleAdmin); err != nil {
		t.Fatalf("promote bob: %v", err)
	}
	if err := s.SetUserRole(ctx, bobID, UserRoleUser); err != nil {
		t.Fatalf("demote bob: %v", err)
	}
	if err := s.SetUserRole(ctx, bobID, "root"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SetUserRole(invalid) err = %v, want ErrInvalidArgument", err)
	}
	if err := s.SetUserRole(ctx, 9999, UserRoleUser); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserRole(absent) err = %v, want ErrNotFound", err)
	}
	if err := s.SetUserDisabled(ctx, 9999, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetUserDisabled(absent) err = %v, want ErrNotFound", err)
	}
	// Currently enabled admin: alice; carol is not counted after being disabled.
	if n, _ := s.CountEnabledAdmins(ctx); n != 1 {
		t.Fatalf("enabled admins = %d, want 1 (alice)", n)
	}

	// —— Networks and global slug ——
	if err := s.CreateNetwork(ctx, Network{ID: "net-x"}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("CreateNetwork(no owner) err = %v, want ErrInvalidArgument", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-x", OwnerUserID: 9999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CreateNetwork(absent owner) err = %v, want ErrNotFound", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "厂区A", OwnerUserID: aliceID, CreatedAt: now}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-a", Name: "dup", OwnerUserID: bobID}); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateNetwork(dup global slug) err = %v, want ErrExists", err)
	}
	netA, err := s.GetNetworkByID(ctx, "net-a")
	if err != nil || netA.UID == 0 || netA.Name != "厂区A" || netA.OwnerUserID != aliceID || !netA.CreatedAt.Equal(now) {
		t.Fatalf("GetNetworkByID = %+v, %v", netA, err)
	}
	if got, err := s.GetNetworkByUID(ctx, netA.UID); err != nil || got.UID != netA.UID || got.ID != "net-a" {
		t.Fatalf("GetNetworkByUID = %+v, %v", got, err)
	}
	if _, err := s.GetNetworkByID(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkByID(absent) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetNetworkByUID(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkByUID(absent) err = %v, want ErrNotFound", err)
	}

	// Any user can create a network and become its owner.
	netB := mustCreateNetwork(t, s, "net-b", bobID)
	if netB.OwnerUserID != bobID || netB.UID == netA.UID {
		t.Fatalf("net-b = %+v", netB)
	}
	if nets, err := s.ListNetworksForUser(ctx, aliceID); err != nil || len(nets) != 1 || nets[0].UID != netA.UID {
		t.Fatalf("ListNetworksForUser(alice) = %+v, %v", nets, err)
	}
	if nets, err := s.ListNetworksForUser(ctx, bobID); err != nil || len(nets) != 1 || nets[0].UID != netB.UID {
		t.Fatalf("ListNetworksForUser(bob) = %+v, %v", nets, err)
	}
	if nets, err := s.ListNetworks(ctx); err != nil || len(nets) != 2 {
		t.Fatalf("ListNetworks = %+v, %v", nets, err)
	}

	// —— Read-only members: only existing, enabled users can be added ——
	if err := s.AddNetworkMember(ctx, netA.UID, bobID, aliceID); err != nil {
		t.Fatalf("AddNetworkMember: %v", err)
	}
	if err := s.AddNetworkMember(ctx, netA.UID, bobID, aliceID); !errors.Is(err, ErrExists) {
		t.Fatalf("AddNetworkMember(dup) err = %v, want ErrExists", err)
	}
	if err := s.AddNetworkMember(ctx, netA.UID, 9999, aliceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AddNetworkMember(absent user) err = %v, want ErrNotFound", err)
	}
	if err := s.AddNetworkMember(ctx, netA.UID, carolID, aliceID); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("AddNetworkMember(disabled user) err = %v, want ErrUserDisabled", err)
	}
	if err := s.AddNetworkMember(ctx, 9999, bobID, aliceID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AddNetworkMember(absent network) err = %v, want ErrNotFound", err)
	}
	mem, err := s.GetNetworkMember(ctx, netA.UID, bobID)
	if err != nil || mem.NetworkUID != netA.UID || mem.UserID != bobID || mem.AddedBy != aliceID || mem.Username != "bob" {
		t.Fatalf("GetNetworkMember = %+v, %v", mem, err)
	}
	if _, err := s.GetNetworkMember(ctx, netA.UID, carolID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetNetworkMember(absent) err = %v, want ErrNotFound", err)
	}
	members, err := s.ListNetworkMembers(ctx, netA.UID)
	if err != nil || len(members) != 1 || members[0].UserID != bobID || members[0].Username != "bob" {
		t.Fatalf("ListNetworkMembers = %+v, %v", members, err)
	}
	if _, err := s.ListNetworkMembers(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListNetworkMembers(absent network) err = %v, want ErrNotFound", err)
	}
	if nets, err := s.ListNetworksForUser(ctx, bobID); err != nil || len(nets) != 2 {
		t.Fatalf("ListNetworksForUser(bob, member) = %+v, %v", nets, err)
	}
	if err := s.RemoveNetworkMember(ctx, netA.UID, bobID); err != nil {
		t.Fatalf("RemoveNetworkMember: %v", err)
	}
	if err := s.RemoveNetworkMember(ctx, netA.UID, bobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RemoveNetworkMember(again) err = %v, want ErrNotFound", err)
	}
	if err := s.RemoveNetworkMember(ctx, 9999, bobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RemoveNetworkMember(absent network) err = %v, want ErrNotFound", err)
	}
	// Re-add for visibility verification.
	if err := s.AddNetworkMember(ctx, netA.UID, bobID, aliceID); err != nil {
		t.Fatalf("AddNetworkMember(re-add): %v", err)
	}

	// —— Nodes ——
	n := Node{
		PeerID:     "peerA",
		NetworkUID: netA.UID,
		Addrs:      []string{"/ip4/127.0.0.1/udp/14001/quic-v1"},
		Version:    "test",
		LastSeen:   now,
	}
	rev1, err := s.PutNode(ctx, n)
	if err != nil {
		t.Fatalf("PutNode: %v", err)
	}
	if rev1 == 0 {
		t.Fatal("revision must be > 0 after PutNode")
	}
	got, err := s.GetNode(ctx, "peerA")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if got.Version != "test" || got.NetworkUID != netA.UID || len(got.Addrs) != 1 {
		t.Fatalf("GetNode roundtrip mismatch: %+v", got)
	}
	if !got.LastSeen.Equal(now) {
		t.Fatalf("LastSeen = %v, want %v", got.LastSeen, now)
	}
	later := now.Add(time.Minute)
	if err := s.TouchNodeSeen(ctx, "peerA", later); err != nil {
		t.Fatalf("TouchNodeSeen: %v", err)
	}
	rev2, err := s.Revision(ctx)
	if err != nil {
		t.Fatalf("Revision: %v", err)
	}
	if rev2 != rev1 {
		t.Fatalf("TouchNodeSeen must not bump revision: %d -> %d", rev1, rev2)
	}
	got, _ = s.GetNode(ctx, "peerA")
	if !got.LastSeen.Equal(later) {
		t.Fatalf("TouchNodeSeen last seen = %+v", got)
	}
	if err := s.TouchNodeSeen(ctx, "ghost", later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TouchNodeSeen(absent) err = %v, want ErrNotFound", err)
	}
	n.Addrs = append(n.Addrs, "/ip4/203.0.113.7/udp/14001/quic-v1")
	rev3, err := s.PutNode(ctx, n)
	if err != nil {
		t.Fatalf("PutNode(update): %v", err)
	}
	if rev3 != rev2+1 {
		t.Fatalf("revision after update = %d, want %d", rev3, rev2+1)
	}
	if nodes, err := s.ListNodes(ctx); err != nil || len(nodes) != 1 || len(nodes[0].Addrs) != 2 {
		t.Fatalf("ListNodes = %+v, %v", nodes, err)
	}
	if _, err := s.PutNode(ctx, Node{PeerID: "peerB", NetworkUID: netB.UID, LastSeen: now}); err != nil {
		t.Fatalf("PutNode(other network): %v", err)
	}
	if nodes, err := s.ListNodes(ctx); err != nil || len(nodes) != 2 {
		t.Fatalf("ListNodes = %+v, %v", nodes, err)
	}
	if err := s.DeleteNode(ctx, "peerB"); err != nil {
		t.Fatalf("DeleteNode(peerB): %v", err)
	}
	revBase, _ := s.Revision(ctx)
	expired, err := s.ExpireNodes(ctx, later.Add(time.Second))
	if err != nil {
		t.Fatalf("ExpireNodes: %v", err)
	}
	if len(expired) != 1 || expired[0] != "peerA" {
		t.Fatalf("expired = %v, want [peerA]", expired)
	}
	if rev4, _ := s.Revision(ctx); rev4 != revBase+1 {
		t.Fatalf("revision after expire = %d, want %d", rev4, revBase+1)
	}
	if _, err := s.GetNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired node still present: %v", err)
	}
	rev5, _ := s.Revision(ctx)
	expired, err = s.ExpireNodes(ctx, time.Now().Add(time.Hour))
	if err != nil || len(expired) != 0 {
		t.Fatalf("ExpireNodes(no-op) = %v, %v", expired, err)
	}
	if rev6, _ := s.Revision(ctx); rev6 != rev5 {
		t.Fatal("empty expire must not bump revision")
	}
	rev7, err := s.PutNode(ctx, n)
	if err != nil || rev7 != rev5+1 {
		t.Fatalf("re-register after expire: rev=%d err=%v, want %d", rev7, err, rev5+1)
	}

	// —— Relays ——
	relayA := Relay{PeerID: "relayA", Addrs: []string{"/ip4/203.0.113.9/udp/4001/quic-v1"}, Region: "test", MaxReservations: 10, LastSeen: now}
	relayB := Relay{PeerID: "relayB", Addrs: []string{"/ip4/203.0.113.10/udp/4001/quic-v1"}, Region: "test", MaxReservations: 20, LastSeen: later}
	if err := s.PutRelay(ctx, relayA); err != nil {
		t.Fatalf("PutRelay: %v", err)
	}
	if err := s.PutRelay(ctx, relayB); err != nil {
		t.Fatalf("PutRelay: %v", err)
	}
	relays, err := s.ListRelays(ctx)
	if err != nil || len(relays) != 2 || relays[0].PeerID != "relayA" || relays[1].PeerID != "relayB" {
		t.Fatalf("ListRelays = %+v, %v", relays, err)
	}
	if relays[0].Region != "test" || relays[0].MaxReservations != 10 || len(relays[0].Addrs) != 1 {
		t.Fatalf("relayA fields = %+v", relays[0])
	}
	if err := s.PutRelay(ctx, relayA); err != nil {
		t.Fatalf("PutRelay(renew): %v", err)
	}
	if revAfterRelay, _ := s.Revision(ctx); revAfterRelay != rev7 {
		t.Fatalf("relay ops must not bump revision: %d -> %d", rev7, revAfterRelay)
	}
	expiredRelays, err := s.ExpireRelays(ctx, now.Add(30*time.Second))
	if err != nil || len(expiredRelays) != 1 || expiredRelays[0] != "relayA" {
		t.Fatalf("ExpireRelays = %v, %v", expiredRelays, err)
	}
	expiredRelays, err = s.ExpireRelays(ctx, later.Add(time.Minute))
	if err != nil || len(expiredRelays) != 1 || expiredRelays[0] != "relayB" {
		t.Fatalf("ExpireRelays(all) = %v, %v", expiredRelays, err)
	}

	// —— Client devices ——
	d1, err := s.CreateClientDevice(ctx, ClientDevice{UserID: aliceID, PeerID: "device-a", Name: "laptop", Platform: "linux"})
	if err != nil || d1.ID == 0 || d1.Status != ClientDeviceActive {
		t.Fatalf("CreateClientDevice = %+v, %v", d1, err)
	}
	d1again, err := s.CreateClientDevice(ctx, ClientDevice{UserID: aliceID, PeerID: "device-a", Name: "laptop-2", Platform: "linux"})
	if err != nil || d1again.ID != d1.ID || d1again.Name != "laptop-2" {
		t.Fatalf("CreateClientDevice(update) = %+v, %v", d1again, err)
	}
	bobDevice, err := s.CreateClientDevice(ctx, ClientDevice{UserID: bobID, PeerID: "device-a", Name: "bob-laptop"})
	if err != nil || bobDevice.ID == d1.ID {
		t.Fatalf("CreateClientDevice(other user) = %+v, %v", bobDevice, err)
	}
	if got, err := s.GetClientDeviceByUserPeer(ctx, aliceID, "device-a"); err != nil || got.ID != d1.ID {
		t.Fatalf("GetClientDeviceByUserPeer = %+v, %v", got, err)
	}
	if got, err := s.GetClientDeviceByUserPeer(ctx, aliceID, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetClientDeviceByUserPeer(absent) = %+v, %v", got, err)
	}
	if list, err := s.ListClientDevicesByUser(ctx, aliceID); err != nil || len(list) != 1 || list[0].ID != d1.ID {
		t.Fatalf("ListClientDevicesByUser = %+v, %v", list, err)
	}
	if err := s.TouchClientDevice(ctx, d1.ID, later); err != nil {
		t.Fatalf("TouchClientDevice: %v", err)
	}
	epoch, err := s.RevokeClientDevice(ctx, d1.ID)
	if err != nil || epoch != 1 {
		t.Fatalf("RevokeClientDevice = %d, %v", epoch, err)
	}
	if _, err := s.RevokeClientDevice(ctx, d1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokeClientDevice(again) err = %v, want ErrNotFound", err)
	}
	if _, err := s.CreateClientDevice(ctx, ClientDevice{UserID: aliceID, PeerID: "device-a"}); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("CreateClientDevice(revoked) err = %v, want ErrDeviceRevoked", err)
	}
	if _, err := s.CreateClientDevice(ctx, ClientDevice{UserID: bobID, PeerID: "device-a", Name: "bob-renamed"}); err != nil {
		t.Fatalf("CreateClientDevice(bob after alice revoke) = %v", err)
	}
	if got, err := s.GetClientDeviceByUserPeer(ctx, aliceID, "device-a"); err != nil || got.Status != ClientDeviceRevoked {
		t.Fatalf("revoked device lookup = %+v, %v", got, err)
	}
	if ids, err := s.ListRevokedDeviceIDs(ctx); err != nil || len(ids) != 1 || ids[0] != d1.ID {
		t.Fatalf("ListRevokedDeviceIDs = %v, %v", ids, err)
	}
	if got, err := s.RevocationEpoch(ctx); err != nil || got != 1 {
		t.Fatalf("RevocationEpoch = %d, %v", got, err)
	}
	if devices, err := s.ListClientDevices(ctx); err != nil || len(devices) != 2 {
		t.Fatalf("ListClientDevices = %+v, %v", devices, err)
	}

	// —— Gateway invites and known_peers ——
	hashA := sha256.Sum256([]byte("tp-enr-aaa"))
	invA := GatewayInvite{ID: "inv-1", NetworkUID: netA.UID, CreatedBy: aliceID, ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := s.CreateGatewayInvite(ctx, invA, hashA[:]); err != nil {
		t.Fatalf("CreateGatewayInvite: %v", err)
	}
	hashDupID := sha256.Sum256([]byte("tp-enr-dup-id"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-1", NetworkUID: netA.UID, ExpiresAt: now.Add(time.Hour)}, hashDupID[:]); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateGatewayInvite(dup id) err = %v, want ErrExists", err)
	}
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-dup-hash", NetworkUID: netA.UID, ExpiresAt: now.Add(time.Hour)}, hashA[:]); !errors.Is(err, ErrExists) {
		t.Fatalf("CreateGatewayInvite(dup hash) err = %v, want ErrExists", err)
	}
	if invites, err := s.ListGatewayInvites(ctx, netA.UID, now); err != nil || len(invites) != 1 ||
		invites[0].ID != "inv-1" || invites[0].NetworkUID != netA.UID || invites[0].CreatedBy != aliceID {
		t.Fatalf("ListGatewayInvites = %+v, %v", invites, err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashDupID[:], "peer-unknown", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RedeemGatewayInvite(unknown) err = %v, want ErrNotFound", err)
	}

	redemption, err := s.RedeemGatewayInvite(ctx, hashA[:], "peer1", now)
	if err != nil || redemption.AlreadyEnrolled || redemption.Invite.ID != "inv-1" || redemption.Invite.NetworkUID != netA.UID {
		t.Fatalf("RedeemGatewayInvite = %+v, %v", redemption, err)
	}
	known, err := s.GetKnownPeer(ctx, "peer1")
	if err != nil || known.NetworkUID != netA.UID || !known.FirstEnrolledAt.Equal(now) {
		t.Fatalf("known peer after redeem = %+v, %v", known, err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashA[:], "peer2", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RedeemGatewayInvite(replay) err = %v, want ErrNotFound", err)
	}

	// A PeerID already bound to the same network redeems a new invite: the invite is not consumed.
	hashSame := sha256.Sum256([]byte("tp-enr-same-peer"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-same", NetworkUID: netA.UID, ExpiresAt: now.Add(time.Hour), CreatedAt: now}, hashSame[:]); err != nil {
		t.Fatal(err)
	}
	redemption, err = s.RedeemGatewayInvite(ctx, hashSame[:], "peer1", now)
	if err != nil || !redemption.AlreadyEnrolled {
		t.Fatalf("RedeemGatewayInvite(same network) = %+v, %v", redemption, err)
	}
	if invites, _ := s.ListGatewayInvites(ctx, netA.UID, now); len(invites) != 1 || invites[0].ID != "inv-same" {
		t.Fatalf("same-network redemption consumed invite: %+v", invites)
	}
	if err := s.DeleteGatewayInvite(ctx, netA.UID, "inv-same"); err != nil {
		t.Fatalf("DeleteGatewayInvite(same) = %v", err)
	}

	// PeerID already bound to another network: the invite is not consumed, and a silent rebind is not allowed.
	hashB := sha256.Sum256([]byte("tp-enr-bbb"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-b", NetworkUID: netB.UID, ExpiresAt: now.Add(time.Hour), CreatedAt: now}, hashB[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashB[:], "peer1", now); !errors.Is(err, ErrPeerEnrolledElsewhere) {
		t.Fatalf("RedeemGatewayInvite(cross-network) err = %v, want ErrPeerEnrolledElsewhere", err)
	}
	if invites, _ := s.ListGatewayInvites(ctx, netB.UID, now); len(invites) != 1 || invites[0].ID != "inv-b" {
		t.Fatalf("cross-network redemption consumed invite: %+v", invites)
	}
	if err := s.DeleteGatewayInvite(ctx, netA.UID, "inv-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteGatewayInvite(wrong network) err = %v, want ErrNotFound", err)
	}

	// Expired invite: redemption returns expired and keeps the record for cleanup/revocation.
	hashExpired := sha256.Sum256([]byte("tp-enr-expired"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-expired", NetworkUID: netA.UID, ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-2 * time.Minute)}, hashExpired[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashExpired[:], "peer-expired", now); !errors.Is(err, ErrGatewayInviteExpired) {
		t.Fatalf("RedeemGatewayInvite(expired) err = %v, want ErrGatewayInviteExpired", err)
	}
	if err := s.DeleteGatewayInvite(ctx, netA.UID, "inv-expired"); err != nil {
		t.Fatalf("DeleteGatewayInvite(expired) = %v", err)
	}

	// The cleanup task deletes expired invites.
	hashClean := sha256.Sum256([]byte("tp-enr-clean"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-clean", NetworkUID: netA.UID, ExpiresAt: now.Add(-time.Second), CreatedAt: now.Add(-time.Hour)}, hashClean[:]); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ExpireGatewayInvites(ctx, now); err != nil || n != 1 {
		t.Fatalf("ExpireGatewayInvites = %d, %v, want 1", n, err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashClean[:], "peer-clean", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RedeemGatewayInvite(cleaned) err = %v, want ErrNotFound", err)
	}

	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peerK", NetworkUID: netA.UID, FirstEnrolledAt: now}); err != nil {
		t.Fatalf("PutKnownPeer: %v", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peerK", NetworkUID: netA.UID, FirstEnrolledAt: later}); err != nil {
		t.Fatalf("PutKnownPeer(re): %v", err)
	}
	k, err := s.GetKnownPeer(ctx, "peerK")
	if err != nil || k.NetworkUID != netA.UID || !k.FirstEnrolledAt.Equal(now) {
		t.Fatalf("GetKnownPeer = %+v, %v（须保留首次入网时间）", k, err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peerK", NetworkUID: netB.UID, FirstEnrolledAt: later}); !errors.Is(err, ErrPeerEnrolledElsewhere) {
		t.Fatalf("PutKnownPeer(cross-network) err = %v, want ErrPeerEnrolledElsewhere", err)
	}
	if ks, err := s.ListKnownPeers(ctx); err != nil || len(ks) != 2 {
		t.Fatalf("ListKnownPeers = %+v, %v", ks, err)
	}
	if err := s.DeleteKnownPeer(ctx, "peerK"); err != nil {
		t.Fatalf("DeleteKnownPeer: %v", err)
	}
	if _, err := s.GetKnownPeer(ctx, "peerK"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetKnownPeer(after delete) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteKnownPeer(ctx, "peerK"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteKnownPeer(again) err = %v, want ErrNotFound", err)
	}

	// DeleteNode (revoke): deletes the node and routes and bumps revision.
	revBeforeDelNode, _ := s.Revision(ctx)
	if err := s.DeleteNode(ctx, "peerA"); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	revAfterDelNode, _ := s.Revision(ctx)
	if revAfterDelNode != revBeforeDelNode+1 {
		t.Fatalf("revision after DeleteNode = %d, want %d", revAfterDelNode, revBeforeDelNode+1)
	}
	if err := s.DeleteNode(ctx, "peerA"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNode(again) err = %v, want ErrNotFound", err)
	}

	rc, err := s.GetRelayConfig(ctx)
	if err != nil || rc.MaxReservations != 4096 || rc.Region != "default" ||
		rc.CircuitDurationSec != 0 || rc.CircuitDataBytes != 0 {
		t.Fatalf("GetRelayConfig default = %+v, %v", rc, err)
	}
	if err := s.UpdateRelayConfig(ctx, RelayConfig{Region: "sh-1", MaxReservations: 8, CircuitDurationSec: 60, CircuitDataBytes: 1 << 20}); err != nil {
		t.Fatalf("UpdateRelayConfig: %v", err)
	}
	rc, err = s.GetRelayConfig(ctx)
	if err != nil || rc.Region != "sh-1" || rc.MaxReservations != 8 || rc.CircuitDurationSec != 60 {
		t.Fatalf("GetRelayConfig = %+v, %v", rc, err)
	}

	// —— Network deletion cascade: nodes/invites/known_peers/members are deleted with the network ——
	netGC := mustCreateNetwork(t, s, "net-gc", aliceID)
	if err := s.AddNetworkMember(ctx, netGC.UID, bobID, aliceID); err != nil {
		t.Fatalf("AddNetworkMember(gc): %v", err)
	}
	if _, err := s.PutNode(ctx, Node{PeerID: "peer-cascade", NetworkUID: netGC.UID, LastSeen: now}); err != nil {
		t.Fatalf("PutNode(cascade): %v", err)
	}
	hashD := sha256.Sum256([]byte("tp-enr-cascade"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-cascade", NetworkUID: netGC.UID, ExpiresAt: now.Add(time.Hour), CreatedAt: now}, hashD[:]); err != nil {
		t.Fatalf("CreateGatewayInvite(cascade): %v", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{PeerID: "peer-cascade", NetworkUID: netGC.UID, FirstEnrolledAt: now}); err != nil {
		t.Fatalf("PutKnownPeer(cascade): %v", err)
	}
	revBeforeNetDel, _ := s.Revision(ctx)
	if err := s.DeleteNetwork(ctx, netGC.UID); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	if revAfter, _ := s.Revision(ctx); revAfter != revBeforeNetDel+1 {
		t.Fatalf("DeleteNetwork must bump revision: %d -> %d", revBeforeNetDel, revAfter)
	}
	if _, err := s.GetNetworkByUID(ctx, netGC.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("network after delete: %v", err)
	}
	if _, err := s.GetNode(ctx, "peer-cascade"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("node after network delete: %v", err)
	}
	if _, err := s.GetKnownPeer(ctx, "peer-cascade"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("known peer after network delete: %v", err)
	}
	if invites, _ := s.ListGatewayInvites(ctx, netGC.UID, now); len(invites) != 0 {
		t.Fatalf("invites after network delete = %+v", invites)
	}
	if _, err := s.GetNetworkMember(ctx, netGC.UID, bobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("member after network delete: %v", err)
	}
	if err := s.DeleteNetwork(ctx, netGC.UID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteNetwork(again) err = %v, want ErrNotFound", err)
	}

	// Audit: the shared implementation can at least append and verify a single chain.
	if err := s.AppendAudit(ctx, AuditEvent{Actor: "tester", Roles: []string{"admin"}, Action: "test"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if breaks, err := s.VerifyAudit(ctx); err != nil || len(breaks) != 0 {
		t.Fatalf("VerifyAudit = %+v, %v", breaks, err)
	}
}

// testLastAdminConcurrent verifies concurrent disable/demote never removes all enabled admins.
// The caller must provide a clean Store containing only test users (exactly two enabled admins at the start).
func testLastAdminConcurrent(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	a, err := s.CreateUser(ctx, User{Username: "adm-a", Role: UserRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateUser(ctx, User{Username: "adm-b", Role: UserRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		// Each round starts from "exactly two enabled admins".
		if err := s.SetUserDisabled(ctx, a, false); err != nil {
			t.Fatal(err)
		}
		if err := s.SetUserRole(ctx, a, UserRoleAdmin); err != nil {
			t.Fatal(err)
		}
		if err := s.SetUserDisabled(ctx, b, false); err != nil {
			t.Fatal(err)
		}
		if err := s.SetUserRole(ctx, b, UserRoleAdmin); err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var errA, errB error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			errA = s.SetUserDisabled(ctx, a, true)
		}()
		go func() {
			defer wg.Done()
			<-start
			errB = s.SetUserDisabled(ctx, b, true)
		}()
		close(start)
		wg.Wait()

		if (errA == nil) == (errB == nil) {
			t.Fatalf("iteration %d: disable a=%v b=%v, want exactly one success", i, errA, errB)
		}
		if n, err := s.CountEnabledAdmins(ctx); err != nil || n != 1 {
			t.Fatalf("iteration %d: enabled admins = %d, %v, want 1", i, n, err)
		}
	}

	// Concurrent disable vs demote: likewise only one may succeed.
	if err := s.SetUserDisabled(ctx, a, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserRole(ctx, a, UserRoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, b, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserRole(ctx, b, UserRoleAdmin); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var errDisable, errDemote error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		errDisable = s.SetUserDisabled(ctx, a, true)
	}()
	go func() {
		defer wg.Done()
		<-start
		errDemote = s.SetUserRole(ctx, b, UserRoleUser)
	}()
	close(start)
	wg.Wait()
	if (errDisable == nil) == (errDemote == nil) {
		t.Fatalf("disable=%v demote=%v, want exactly one success", errDisable, errDemote)
	}
	if n, err := s.CountEnabledAdmins(ctx); err != nil || n != 1 {
		t.Fatalf("enabled admins = %d, %v, want 1", n, err)
	}
}

func TestGatewayInviteRedeemAtomic(t *testing.T) {
	s := NewMem()
	ctx := context.Background()
	ownerID, err := s.CreateUser(ctx, User{Username: "atomic-owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNetwork(ctx, Network{ID: "net-atomic", OwnerUserID: ownerID}); err != nil {
		t.Fatal(err)
	}
	net, err := s.GetNetworkByID(ctx, "net-atomic")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("tp-enr-concurrent"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{ID: "inv-c", NetworkUID: net.UID, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}, hash[:]); err != nil {
		t.Fatal(err)
	}
	const workers = 40
	var wg sync.WaitGroup
	var ok int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := s.RedeemGatewayInvite(ctx, hash[:], fmt.Sprintf("peer-%d", i), time.Now()); err == nil {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("successful redemptions = %d, want 1", ok)
	}
	if invites, _ := s.ListGatewayInvites(ctx, net.UID, time.Now()); len(invites) != 0 {
		t.Fatalf("invite remains after redemption: %+v", invites)
	}
	if peers, _ := s.ListKnownPeers(ctx); len(peers) != 1 {
		t.Fatalf("known peers = %+v, want exactly one", peers)
	}
}

// testStoreDisplayNames covers scoping and uniqueness of center-managed names, plus registration/redemption preservation semantics.
func testStoreDisplayNames(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	ownerID := mustCreateUser(t, s, "display-owner", "")
	netA := mustCreateNetwork(t, s, "display-net-a", ownerID)
	netB := mustCreateNetwork(t, s, "display-net-b", ownerID)

	// —— Relays: names are globally unique; registration renewal must not overwrite center names ——
	relayA := Relay{
		PeerID: "display-relay-a", Addrs: []string{"/ip4/203.0.113.21/udp/4001/quic-v1"},
		Region: "tokyo", MaxReservations: 10, LastSeen: now,
	}
	relayB := Relay{
		PeerID: "display-relay-b", Addrs: []string{"/ip4/203.0.113.22/udp/4001/quic-v1"},
		Region: "osaka", MaxReservations: 10, LastSeen: now,
	}
	for _, r := range []Relay{relayA, relayB} {
		if err := s.PutRelay(ctx, r); err != nil {
			t.Fatalf("PutRelay(%s): %v", r.PeerID, err)
		}
	}
	if err := s.SetRelayDisplayName(ctx, "display-relay-missing", "nowhere"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetRelayDisplayName(missing) err = %v, want ErrNotFound", err)
	}
	if err := s.SetRelayDisplayName(ctx, relayA.PeerID, "Tokyo Edge"); err != nil {
		t.Fatalf("SetRelayDisplayName(relayA): %v", err)
	}
	if err := s.SetRelayDisplayName(ctx, relayA.PeerID, "Tokyo Edge"); err != nil {
		t.Fatalf("SetRelayDisplayName(relayA, idempotent): %v", err)
	}
	if err := s.SetRelayDisplayName(ctx, relayB.PeerID, "tokyo EDGE"); !errors.Is(err, ErrNameConflict) {
		t.Fatalf("SetRelayDisplayName(duplicate) err = %v, want ErrNameConflict", err)
	}
	relayB.Region = "osaka-renewed"
	relayB.DisplayName = "registration overwrite"
	if err := s.PutRelay(ctx, relayB); err != nil {
		t.Fatalf("PutRelay(renew relayB): %v", err)
	}
	relays, err := s.ListRelays(ctx)
	if err != nil || len(relays) != 2 {
		t.Fatalf("ListRelays = %+v, %v", relays, err)
	}
	relayNames := make(map[string]string, len(relays))
	for _, r := range relays {
		relayNames[r.PeerID] = r.DisplayName
	}
	if relayNames[relayA.PeerID] != "Tokyo Edge" || relayNames[relayB.PeerID] != "" {
		t.Fatalf("relay names after renew = %+v", relayNames)
	}
	if err := s.SetRelayDisplayName(ctx, relayB.PeerID, "Osaka Edge"); err != nil {
		t.Fatalf("SetRelayDisplayName(relayB): %v", err)
	}
	if err := s.SetRelayDisplayName(ctx, relayA.PeerID, ""); err != nil {
		t.Fatalf("SetRelayDisplayName(clear relayA): %v", err)
	}
	if err := s.SetRelayDisplayName(ctx, relayB.PeerID, "Tokyo Edge"); err != nil {
		t.Fatalf("SetRelayDisplayName(reuse cleared name): %v", err)
	}
	relays, err = s.ListRelays(ctx)
	if err != nil {
		t.Fatalf("ListRelays: %v", err)
	}
	relayNames = make(map[string]string, len(relays))
	for _, r := range relays {
		relayNames[r.PeerID] = r.DisplayName
	}
	if relayNames[relayA.PeerID] != "" || relayNames[relayB.PeerID] != "Tokyo Edge" {
		t.Fatalf("relay names after rename = %+v", relayNames)
	}

	// —— Invite names: case-insensitively unique within a network, repeatable across networks ——
	hashInviteA := sha256.Sum256([]byte("display-invite-a"))
	invA := GatewayInvite{
		ID: "display-invite-a", NetworkUID: netA.UID, DisplayName: "Gateway One",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := s.CreateGatewayInvite(ctx, invA, hashInviteA[:]); err != nil {
		t.Fatalf("CreateGatewayInvite(named): %v", err)
	}
	hashDup := sha256.Sum256([]byte("display-invite-dup"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{
		ID: "display-invite-dup", NetworkUID: netA.UID, DisplayName: "gateway ONE",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}, hashDup[:]); !errors.Is(err, ErrNameConflict) {
		t.Fatalf("CreateGatewayInvite(duplicate name) err = %v, want ErrNameConflict", err)
	}
	hashInviteB := sha256.Sum256([]byte("display-invite-b"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{
		ID: "display-invite-b", NetworkUID: netB.UID, DisplayName: "Gateway One",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}, hashInviteB[:]); err != nil {
		t.Fatalf("CreateGatewayInvite(same name other network): %v", err)
	}
	invites, err := s.ListGatewayInvites(ctx, netA.UID, now)
	if err != nil || len(invites) != 1 || invites[0].DisplayName != "Gateway One" {
		t.Fatalf("ListGatewayInvites(netA) = %+v, %v", invites, err)
	}

	// Redemption binds the name to the known peer.
	redemption, err := s.RedeemGatewayInvite(ctx, hashInviteA[:], "display-peer-a", now)
	if err != nil || redemption.Invite.DisplayName != "Gateway One" {
		t.Fatalf("RedeemGatewayInvite(netA) = %+v, %v", redemption, err)
	}
	peerA, err := s.GetKnownPeer(ctx, "display-peer-a")
	if err != nil || peerA.DisplayName != "Gateway One" {
		t.Fatalf("known peer after redeem = %+v, %v", peerA, err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashInviteB[:], "display-peer-b", now); err != nil {
		t.Fatalf("RedeemGatewayInvite(netB): %v", err)
	}

	// —— Gateway names: case-insensitively unique within a network, repeatable across networks ——
	if err := s.SetGatewayDisplayName(ctx, netB.UID, "display-peer-b", "tokyo gateway"); err != nil {
		t.Fatalf("SetGatewayDisplayName(netB): %v", err)
	}
	if err := s.SetGatewayDisplayName(ctx, netA.UID, "display-peer-a", "Tokyo Gateway"); err != nil {
		t.Fatalf("SetGatewayDisplayName(netA): %v", err)
	}
	if err := s.SetGatewayDisplayName(ctx, netA.UID, "display-peer-a", "Tokyo Gateway"); err != nil {
		t.Fatalf("SetGatewayDisplayName(netA, idempotent): %v", err)
	}
	if err := s.SetGatewayDisplayName(ctx, netB.UID, "display-peer-a", "wrong network"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetGatewayDisplayName(wrong network) err = %v, want ErrNotFound", err)
	}
	if err := s.SetGatewayDisplayName(ctx, netA.UID, "display-peer-missing", "nowhere"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetGatewayDisplayName(missing) err = %v, want ErrNotFound", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{
		PeerID: "display-peer-c", NetworkUID: netA.UID, FirstEnrolledAt: now,
	}); err != nil {
		t.Fatalf("PutKnownPeer(peerC): %v", err)
	}
	if err := s.SetGatewayDisplayName(ctx, netA.UID, "display-peer-c", "TOKYO gateway"); !errors.Is(err, ErrNameConflict) {
		t.Fatalf("SetGatewayDisplayName(duplicate in network) err = %v, want ErrNameConflict", err)
	}
	if err := s.SetGatewayDisplayName(ctx, netA.UID, "display-peer-c", "Osaka Gateway"); err != nil {
		t.Fatalf("SetGatewayDisplayName(peerC): %v", err)
	}
	// A registration renewal with an empty name preserves the center-managed name.
	if err := s.PutKnownPeer(ctx, KnownPeer{
		PeerID: "display-peer-c", NetworkUID: netA.UID, FirstEnrolledAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("PutKnownPeer(renew peerC): %v", err)
	}
	peerC, err := s.GetKnownPeer(ctx, "display-peer-c")
	if err != nil || peerC.DisplayName != "Osaka Gateway" || !peerC.FirstEnrolledAt.Equal(now) {
		t.Fatalf("known peer C after renew = %+v, %v", peerC, err)
	}

	// Redeeming with a name that collides with an existing gateway: fails and keeps the invite; after the name is released, redemption succeeds.
	hashConflict := sha256.Sum256([]byte("display-invite-conflict"))
	if err := s.CreateGatewayInvite(ctx, GatewayInvite{
		ID: "display-invite-conflict", NetworkUID: netA.UID, DisplayName: "Shared Gateway",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}, hashConflict[:]); err != nil {
		t.Fatalf("CreateGatewayInvite(conflict probe): %v", err)
	}
	if err := s.PutKnownPeer(ctx, KnownPeer{
		PeerID: "display-peer-d", NetworkUID: netA.UID, DisplayName: "shared gateway", FirstEnrolledAt: now,
	}); err != nil {
		t.Fatalf("PutKnownPeer(peerD): %v", err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashConflict[:], "display-peer-e", now); !errors.Is(err, ErrNameConflict) {
		t.Fatalf("RedeemGatewayInvite(name conflict) err = %v, want ErrNameConflict", err)
	}
	invites, err = s.ListGatewayInvites(ctx, netA.UID, now)
	if err != nil {
		t.Fatalf("ListGatewayInvites after conflict: %v", err)
	}
	found := false
	for _, inv := range invites {
		if inv.ID == "display-invite-conflict" {
			found = true
		}
	}
	if !found {
		t.Fatalf("conflicting invite was consumed: %+v", invites)
	}
	if err := s.SetGatewayDisplayName(ctx, netA.UID, "display-peer-d", ""); err != nil {
		t.Fatalf("SetGatewayDisplayName(clear peerD): %v", err)
	}
	if _, err := s.RedeemGatewayInvite(ctx, hashConflict[:], "display-peer-e", now); err != nil {
		t.Fatalf("RedeemGatewayInvite(after name release): %v", err)
	}
	peerE, err := s.GetKnownPeer(ctx, "display-peer-e")
	if err != nil || peerE.DisplayName != "Shared Gateway" {
		t.Fatalf("known peer E = %+v, %v", peerE, err)
	}

	// Clearing the name reverts it to unnamed.
	if err := s.SetGatewayDisplayName(ctx, netA.UID, "display-peer-a", ""); err != nil {
		t.Fatalf("SetGatewayDisplayName(clear peerA): %v", err)
	}
	peerA, err = s.GetKnownPeer(ctx, "display-peer-a")
	if err != nil || peerA.DisplayName != "" {
		t.Fatalf("known peer A after clear = %+v, %v", peerA, err)
	}
}
