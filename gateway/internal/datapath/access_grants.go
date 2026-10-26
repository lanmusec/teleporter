package datapath

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayaddr"
)

// prefixMapping is one validated real/virtual prefix pair from the center.
type prefixMapping struct {
	real    netip.Prefix
	virtual netip.Prefix
}

// enabledRealAccessGrants validates the enabled access grant digest and returns its unique
// real /32 addresses. Every access grant must be covered by one of the gateway's
// mappings, and its virtual address must be the same-mask mapping of the real
// address. Invalid center data fails closed.
func enabledRealAccessGrants(accessGrants []*proto.OverlayGatewayAccessGrant, mappings []prefixMapping) ([]netip.Addr, error) {
	seen := make(map[netip.Addr]struct{}, len(accessGrants))
	out := make([]netip.Addr, 0, len(accessGrants))
	for _, accessGrant := range accessGrants {
		if accessGrant == nil || !accessGrant.GetEnabled() {
			continue
		}
		real, err := netip.ParseAddr(strings.TrimSpace(accessGrant.GetRealAddress()))
		if err != nil || !real.Is4() {
			return nil, fmt.Errorf("access grant %d real_address %q is not IPv4", accessGrant.GetId(), accessGrant.GetRealAddress())
		}
		real = real.Unmap()

		var matched *prefixMapping
		for i := range mappings {
			if mappings[i].real.Contains(real) {
				matched = &mappings[i]
				break
			}
		}
		if matched == nil {
			return nil, fmt.Errorf("access grant %d real_address %s is outside the real prefixes", accessGrant.GetId(), real)
		}

		virtualText := strings.TrimSpace(accessGrant.GetVirtualAddress())
		if virtualText == "" {
			return nil, fmt.Errorf("access grant %d has no virtual_address", accessGrant.GetId())
		}
		virtual, err := netip.ParseAddr(virtualText)
		if err != nil || !virtual.Is4() {
			return nil, fmt.Errorf("access grant %d virtual_address %q is not IPv4", accessGrant.GetId(), virtualText)
		}
		virtual = virtual.Unmap()
		if !matched.virtual.Contains(virtual) {
			return nil, fmt.Errorf("access grant %d virtual_address %s is outside virtual prefix %s",
				accessGrant.GetId(), virtual, matched.virtual)
		}
		mapped, err := overlayaddr.MapAddr(real, matched.real, matched.virtual)
		if err != nil {
			return nil, fmt.Errorf("access grant %d mapping: %w", accessGrant.GetId(), err)
		}
		if mapped != virtual {
			return nil, fmt.Errorf("access grant %d virtual_address %s does not match mapped address %s",
				accessGrant.GetId(), virtual, mapped)
		}

		if _, ok := seen[real]; ok {
			continue
		}
		seen[real] = struct{}{}
		out = append(out, real)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}
