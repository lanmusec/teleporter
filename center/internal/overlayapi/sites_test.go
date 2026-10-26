package overlayapi

import (
	"net/netip"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
)

func modeEntry(peerID string, real, virtual string) sitePrefixMode {
	return sitePrefixMode{
		peer:    peer.ID(peerID),
		real:    netip.MustParsePrefix(real),
		virtual: netip.MustParsePrefix(virtual),
	}
}

func TestComputeSitePrefixModesDisjoint(t *testing.T) {
	entries := []sitePrefixMode{
		modeEntry("gw-b", "192.168.2.0/24", "10.241.2.0/24"),
		modeEntry("gw-a", "192.168.1.0/24", "10.241.1.0/24"),
	}
	got := computeSitePrefixModes(entries)
	if len(got) != 2 {
		t.Fatalf("modes = %+v", got)
	}
	if got[0].peer != "gw-a" || got[0].mode != siteModeReal || got[0].conflictGroup != "" {
		t.Fatalf("first mode = %+v", got[0])
	}
	if got[1].peer != "gw-b" || got[1].mode != siteModeReal {
		t.Fatalf("second mode = %+v", got[1])
	}
}

func TestComputeSitePrefixModesOverlapGroup(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
	}{
		{"identical", "192.168.1.0/24", "192.168.1.0/24"},
		{"contained", "192.168.0.0/16", "192.168.1.0/24"},
		{"same-host-prefix", "192.168.1.0/25", "192.168.1.0/24"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := computeSitePrefixModes([]sitePrefixMode{
				modeEntry("gw-a", tc.a, "10.241.1.0/24"),
				modeEntry("gw-b", tc.b, "10.241.2.0/24"),
			})
			for _, mode := range got {
				if mode.mode != siteModeVirtual {
					t.Fatalf("mode %+v is not virtual", mode)
				}
				if mode.conflictGroup == "" || mode.conflictGroup != got[0].conflictGroup {
					t.Fatalf("conflict groups = %+v", got)
				}
			}
		})
	}
}

func TestComputeSitePrefixModesTransitive(t *testing.T) {
	got := computeSitePrefixModes([]sitePrefixMode{
		modeEntry("gw-a", "10.0.0.0/8", "10.241.1.0/8"),
		modeEntry("gw-b", "10.1.0.0/16", "10.241.2.0/16"),
		modeEntry("gw-c", "10.1.1.0/24", "10.241.3.0/24"),
		modeEntry("gw-d", "172.16.0.0/24", "10.241.4.0/24"),
	})
	if len(got) != 4 {
		t.Fatalf("modes = %+v", got)
	}
	group := got[0].conflictGroup
	if group == "" {
		t.Fatalf("group is empty: %+v", got)
	}
	for _, mode := range got[:3] {
		if mode.mode != siteModeVirtual || mode.conflictGroup != group {
			t.Fatalf("group member = %+v", mode)
		}
	}
	if last := got[3]; last.mode != siteModeReal || last.conflictGroup != "" {
		t.Fatalf("disjoint member = %+v", last)
	}
}

func TestComputeSitePrefixModesIgnoresSameGateway(t *testing.T) {
	got := computeSitePrefixModes([]sitePrefixMode{
		modeEntry("gw-a", "10.0.0.0/8", "10.241.1.0/8"),
		modeEntry("gw-a", "10.1.0.0/16", "10.241.2.0/16"),
	})
	for _, mode := range got {
		if mode.mode != siteModeReal || mode.conflictGroup != "" {
			t.Fatalf("same-gateway mode = %+v", mode)
		}
	}
}

func TestComputeSitePrefixModesStableGroupIDs(t *testing.T) {
	entries := []sitePrefixMode{
		modeEntry("gw-d", "10.0.128.0/17", "10.241.4.0/17"),
		modeEntry("gw-b", "192.168.1.128/25", "10.241.2.0/24"),
		modeEntry("gw-c", "10.0.0.0/16", "10.241.3.0/16"),
		modeEntry("gw-a", "192.168.1.0/24", "10.241.1.0/24"),
	}
	groupsByReal := func(modes []sitePrefixMode) map[string]string {
		out := make(map[string]string)
		for _, mode := range modes {
			out[mode.real.String()] = mode.conflictGroup
			if mode.mode != siteModeVirtual {
				t.Fatalf("mode = %+v, want virtual", mode)
			}
		}
		return out
	}
	first := groupsByReal(computeSitePrefixModes(entries))
	if len(first) != 4 || first["192.168.1.0/24"] == "" || first["10.0.0.0/16"] == "" {
		t.Fatalf("groups = %+v", first)
	}
	if first["192.168.1.0/24"] != first["192.168.1.128/25"] {
		t.Fatalf("overlapping 192.168 prefixes have different groups: %+v", first)
	}
	if first["10.0.128.0/17"] != first["10.0.0.0/16"] {
		t.Fatalf("overlapping 10 prefixes have different groups: %+v", first)
	}
	if first["192.168.1.0/24"] == first["10.0.128.0/17"] {
		t.Fatalf("distinct groups share an id: %+v", first)
	}

	// Input order must not change the derived groups.
	shuffled := []sitePrefixMode{entries[0], entries[2], entries[1], entries[3]}
	second := groupsByReal(computeSitePrefixModes(shuffled))
	for real, group := range first {
		if second[real] != group {
			t.Fatalf("group for %s changed: %q -> %q", real, group, second[real])
		}
	}
}
