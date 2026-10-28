package gateway

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/gateway/internal/datapath"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlaydata"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

func TestCloneBindingsPreservesSnapshotFields(t *testing.T) {
	original := &proto.OverlayClientBinding{
		DeviceId:     11,
		PeerId:       []byte("stable-peer"),
		Networks:     []uint64{100, 101},
		VirtualIp:    "10.240.0.10",
		LastSeenUnix: 1_700_000_000,
		UserId:       7,
	}
	clones := cloneBindings([]*proto.OverlayClientBinding{nil, original})
	if len(clones) != 1 {
		t.Fatalf("cloneBindings returned %d bindings, want 1", len(clones))
	}
	clone := clones[0]
	if clone.GetDeviceId() != original.GetDeviceId() ||
		clone.GetUserId() != original.GetUserId() ||
		clone.GetVirtualIp() != original.GetVirtualIp() ||
		clone.GetLastSeenUnix() != original.GetLastSeenUnix() ||
		!slices.Equal(clone.GetPeerId(), original.GetPeerId()) ||
		!slices.Equal(clone.GetNetworks(), original.GetNetworks()) {
		t.Fatalf("cloneBindings = %+v, want fields preserved from %+v", clone, original)
	}
	originalPeer := append([]byte(nil), original.GetPeerId()...)
	originalNetworks := append([]uint64(nil), original.GetNetworks()...)
	clone.PeerId[0] = 'x'
	clone.Networks[0] = 999
	if !slices.Equal(original.GetPeerId(), originalPeer) || !slices.Equal(original.GetNetworks(), originalNetworks) {
		t.Fatal("cloneBindings aliased the source binding's slices")
	}
}

// snapshotDataPlane records applied policy without touching the host.
type snapshotDataPlane struct {
	applied []datapath.Policy
}

func (d *snapshotDataPlane) Read([]byte) (int, error) { return 0, io.EOF }
func (d *snapshotDataPlane) Write([]byte) error       { return nil }
func (d *snapshotDataPlane) IfName() string           { return "tun-test" }

func (d *snapshotDataPlane) Apply(_ context.Context, policy datapath.Policy) error {
	d.applied = append(d.applied, policy)
	return nil
}

func (d *snapshotDataPlane) SetActiveSources(context.Context, []netip.Addr) error { return nil }
func (d *snapshotDataPlane) Close() error                                         { return nil }

// TestCachedBindingsSurviveRelayChangeReapply covers the state path
// onRelayChange uses after registerOverlay: it re-applies the client/access
// grant snapshot cached by syncOnce instead of fetching fresh center state.
// A regression that drops UserId from the cached bindings closes every active
// session until the next successful GatewaySync.
func TestCachedBindingsSurviveRelayChangeReapply(t *testing.T) {
	for _, tt := range []struct {
		name         string
		cachedUserID uint64
		wantSession  bool
	}{
		{name: "matching user stays authorized", cachedUserID: 7, wantSession: true},
		{name: "changed user closes session", cachedUserID: 8, wantSession: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newAuthFixture(t)
			grant := &proto.OverlayGatewayAccessGrant{
				Id: 3, RealAddress: "10.241.0.20", VirtualAddress: "10.241.0.20", Enabled: true,
			}
			server, client := f.stream(t)
			go f.mgr.open(server)
			writeAuth(t, client, f.tag, f.auth(t, 7,
				&proto.OverlaySessionGrant{
					AccessGrantId: 3, NetworkUid: 100, DestPrefix: "10.241.0.20/32",
					Protocol: "tcp", Ports: "443", Mode: sessionauth.ModeVirtual,
				}))
			eventually(t, "verified session", func() bool { return f.mgr.Count() == 1 })

			cfg := &Config{RealPrefixes: []string{"10.241.0.0/24"}}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			g := &Gateway{
				cfg:      cfg,
				log:      log,
				dp:       &snapshotDataPlane{},
				sessions: f.mgr,
				metrics:  newGatewayMetrics(),
				relays:   newRelayManager(cfg, nil, nil, log),
			}
			// syncOnce caches center state as clones. The relay-change path
			// feeds those cached accessors back through applySnapshot.
			g.lastClients = cloneBindings([]*proto.OverlayClientBinding{{
				DeviceId: 11, PeerId: []byte(f.device), Networks: []uint64{100},
				VirtualIp: f.vip.String(), LastSeenUnix: time.Now().Unix(), UserId: tt.cachedUserID,
			}})
			g.lastAccessGrants = cloneAccessGrants([]*proto.OverlayGatewayAccessGrant{grant})
			g.revision = 1
			mappings := []*proto.OverlayPrefixMapping{{
				RealPrefix: "10.241.0.0/24", VirtualPrefix: "100.64.0.0/24",
			}}
			if err := g.applySnapshot(context.Background(), mappings, g.currentClients(),
				g.currentAccessGrants(), g.currentSites(), g.policyRevision()); err != nil {
				t.Fatalf("applySnapshot: %v", err)
			}

			if !tt.wantSession {
				eventually(t, "changed-user session close", func() bool { return f.mgr.Count() == 0 })
				return
			}
			if got := f.mgr.Count(); got != 1 {
				t.Fatalf("session count after relay-change reapply = %d, want 1", got)
			}
			if err := overlaydata.WriteSessionFrame(client, overlaydata.TypeIPv4, f.tag,
				testIPv4Packet(f.vip.String(), "10.241.0.20", 6, 443)); err != nil {
				t.Fatal(err)
			}
			select {
			case <-f.packets:
			case <-time.After(time.Second):
				t.Fatal("granted packet stopped reaching TUN after relay-change reapply")
			}
		})
	}
}
