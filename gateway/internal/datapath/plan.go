package datapath

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/lanmusec/teleporter/shared/overlayaddr"
)

// sitePlan is one validated remote wire prefix.
type sitePlan struct {
	peerID string
	prefix netip.Prefix
	mode   string
}

// normalizeLocalPrefixes validates the local endpoint modes against the center
// mappings. The local mode table must cover every mapping exactly once; partial
// or stale data fails closed so the gateway never source-NATs only a subset of
// its LAN prefixes.
func normalizeLocalPrefixes(local []LocalPrefix, pairs []prefixMapping) ([]LocalPrefix, error) {
	if len(local) == 0 {
		return nil, nil
	}
	if len(pairs) == 0 {
		return nil, fmt.Errorf("local site modes require overlay prefix mappings")
	}
	byReal := make(map[netip.Prefix]prefixMapping, len(pairs))
	for _, pair := range pairs {
		byReal[pair.real] = pair
	}
	out := make([]LocalPrefix, 0, len(local))
	seenReal := make(map[netip.Prefix]struct{}, len(local))
	seenVirtual := make(map[netip.Prefix]struct{}, len(local))
	for _, entry := range local {
		switch entry.Mode {
		case SiteModeReal, SiteModeVirtual:
		default:
			return nil, fmt.Errorf("local prefix %s has invalid site mode %q", entry.Real, entry.Mode)
		}
		real, err := overlayaddr.NormalizeReal("local real prefix", entry.Real)
		if err != nil {
			return nil, err
		}
		virtual, err := overlayaddr.NormalizeVirtual("local virtual prefix", entry.Virtual)
		if err != nil {
			return nil, err
		}
		if _, err := overlayaddr.MapPrefix(real, virtual); err != nil {
			return nil, fmt.Errorf("local prefix %s: %w", real, err)
		}
		mapping, ok := byReal[real]
		if !ok {
			return nil, fmt.Errorf("local prefix %s is not in the center mappings", real)
		}
		if mapping.virtual != virtual {
			return nil, fmt.Errorf("local prefix %s virtual %s does not match mapping %s",
				real, virtual, mapping.virtual)
		}
		if _, ok := seenReal[real]; ok {
			return nil, fmt.Errorf("duplicate local real prefix %s", real)
		}
		if _, ok := seenVirtual[virtual]; ok {
			return nil, fmt.Errorf("duplicate local virtual prefix %s", virtual)
		}
		seenReal[real] = struct{}{}
		seenVirtual[virtual] = struct{}{}
		out = append(out, LocalPrefix{Real: real, Virtual: virtual, Mode: entry.Mode})
	}
	if len(out) != len(pairs) {
		return nil, fmt.Errorf("local site modes cover %d prefixes, center mappings have %d",
			len(out), len(pairs))
	}
	// A virtual prefix that overlaps another local prefix makes DNAT ambiguous:
	// a real destination could be rewritten as if it were a virtual address.
	for i := range out {
		for j := range out {
			if i == j {
				continue
			}
			if out[i].Virtual.Overlaps(out[j].Real) {
				return nil, fmt.Errorf("local virtual prefix %s overlaps local real prefix %s",
					out[i].Virtual, out[j].Real)
			}
			if out[i].Virtual.Overlaps(out[j].Virtual) {
				return nil, fmt.Errorf("local virtual prefixes %s and %s overlap",
					out[i].Virtual, out[j].Virtual)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Real.String() < out[j].Real.String() })
	return out, nil
}

// normalizeSitePrefixes validates remote wire prefixes and removes any overlap
// with local prefixes, active client VIPs, or another remote site. A remote
// virtual-mode site's nominal real prefix is intentionally not considered: it
// may overlap the local LAN, which is the conflict virtual mode exists to
// resolve.
func normalizeSitePrefixes(sites []SitePrefix, localReals, localVirtuals []netip.Prefix,
	active []netip.Addr) ([]sitePlan, error) {
	out := make([]sitePlan, 0, len(sites))
	for _, site := range sites {
		if site.PeerID == "" {
			return nil, fmt.Errorf("site prefix %s has no peer id", site.Prefix)
		}
		var name string
		switch site.Mode {
		case SiteModeReal:
			name = "site real prefix"
		case SiteModeVirtual:
			name = "site virtual prefix"
		default:
			return nil, fmt.Errorf("site %s has invalid site mode %q", site.PeerID, site.Mode)
		}
		prefix, err := overlayaddr.NormalizeReal(name, site.Prefix)
		if err != nil {
			return nil, fmt.Errorf("site %s: %w", site.PeerID, err)
		}
		for _, local := range localReals {
			if prefix.Overlaps(local) {
				return nil, fmt.Errorf("site %s prefix %s overlaps local real prefix %s",
					site.PeerID, prefix, local)
			}
		}
		for _, local := range localVirtuals {
			if prefix.Overlaps(local) {
				return nil, fmt.Errorf("site %s prefix %s overlaps local virtual prefix %s",
					site.PeerID, prefix, local)
			}
		}
		for _, addr := range active {
			if prefix.Contains(addr) {
				return nil, fmt.Errorf("site %s prefix %s overlaps active client VIP %s",
					site.PeerID, prefix, addr)
			}
		}
		for _, existing := range out {
			if prefix.Overlaps(existing.prefix) {
				return nil, fmt.Errorf("site %s prefix %s overlaps remote site prefix %s",
					site.PeerID, prefix, existing.prefix)
			}
		}
		out = append(out, sitePlan{peerID: site.PeerID, prefix: prefix, mode: site.Mode})
	}
	sort.Slice(out, func(i, j int) bool {
		if cmp := out[i].prefix.Addr().Compare(out[j].prefix.Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].prefix.Bits() < out[j].prefix.Bits()
	})
	return out, nil
}

type policyRender struct {
	table               string
	tunName             string
	lanIface            string
	snatAddress         string
	pairs               []prefixMapping
	local               []LocalPrefix
	sites               []sitePlan
	allowedDestinations []netip.Prefix
}

func renderBase(table, tunName, lanIface string, mtu int) string {
	return fmt.Sprintf(`table ip %[1]s {
  set active_src {
    type ipv4_addr
    flags interval
    auto-merge
  }
  set allowed_dst {
    type ipv4_addr
    flags interval
    auto-merge
  }
  set local_real {
    type ipv4_addr
    flags interval
    auto-merge
  }
  set local_virtual {
    type ipv4_addr
    flags interval
    auto-merge
  }
  set local_virtual_mode_real {
    type ipv4_addr
    flags interval
    auto-merge
  }
  set remote_real {
    type ipv4_addr
    flags interval
    auto-merge
  }
  set remote_virtual {
    type ipv4_addr
    flags interval
    auto-merge
  }
  chain site_acl {
    ip daddr @local_real counter accept
    ip daddr @local_virtual counter accept
    counter drop comment "site-dst-not-local"
  }
  chain acl {
    type filter hook prerouting priority raw; policy accept;
    iifname "%[2]s" ip saddr @active_src ip daddr != @allowed_dst counter drop comment "deny-unmapped-dst"
    iifname "%[2]s" ip saddr @active_src accept
    iifname "%[2]s" ip saddr @remote_real jump site_acl
    iifname "%[2]s" ip saddr @remote_virtual jump site_acl
    iifname "%[2]s" counter drop comment "deny-unbound-src"
  }
  chain dnat_chain {
    type nat hook prerouting priority dstnat; policy accept;
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    ct state established,related counter accept
    iifname "%[2]s" oifname "%[3]s" ip saddr @active_src ip daddr @local_real counter accept comment "tporter-inbound"
    iifname "%[2]s" oifname "%[3]s" ip saddr @remote_real ip daddr @local_real counter accept comment "site-inbound-real"
    iifname "%[2]s" oifname "%[3]s" ip saddr @remote_virtual ip daddr @local_real counter accept comment "site-inbound-virtual"
    iifname "%[2]s" oifname "%[3]s" counter drop comment "deny-tun-to-lan"
    iifname "%[3]s" oifname "%[2]s" ip saddr @local_real ip daddr @remote_real counter accept comment "site-outbound-real"
    iifname "%[3]s" oifname "%[2]s" ip saddr @local_real ip daddr @remote_virtual counter accept comment "site-outbound-virtual"
    iifname "%[3]s" oifname "%[2]s" counter drop comment "deny-new-inbound"
  }
  chain mss {
    type filter hook forward priority mangle; policy accept;
    iifname "%[2]s" oifname "%[3]s" tcp flags syn tcp option maxseg size set %[4]d
    iifname "%[3]s" oifname "%[2]s" tcp flags syn tcp option maxseg size set %[4]d
  }
  chain snat_chain {
    type nat hook postrouting priority srcnat; policy accept;
  }
}`, table, tunName, lanIface, mtu-40)
}

func renderPolicy(p policyRender) (string, error) {
	if len(p.pairs) == 0 {
		return "", fmt.Errorf("no usable overlay prefix mappings")
	}
	reals := make([]netip.Prefix, 0, len(p.pairs))
	virtuals := make([]netip.Prefix, 0, len(p.pairs))
	dnatMap := make([]string, 0, len(p.pairs))
	for _, pair := range p.pairs {
		reals = append(reals, pair.real)
		virtuals = append(virtuals, pair.virtual)
		dnatMap = append(dnatMap, fmt.Sprintf("%s : %s", pair.virtual, pair.real))
	}
	sortPrefixes(reals)
	sortPrefixes(virtuals)

	var localVirtualModeReals []netip.Prefix
	var snatMap []string
	for _, entry := range p.local {
		if entry.Mode != SiteModeVirtual {
			continue
		}
		localVirtualModeReals = append(localVirtualModeReals, entry.Real)
		snatMap = append(snatMap, fmt.Sprintf("%s : %s", entry.Real, entry.Virtual))
	}
	sortPrefixes(localVirtualModeReals)

	var remoteReal, remoteVirtual []netip.Prefix
	for _, site := range p.sites {
		if site.mode == SiteModeVirtual {
			remoteVirtual = append(remoteVirtual, site.prefix)
		} else {
			remoteReal = append(remoteReal, site.prefix)
		}
	}

	var b strings.Builder
	writePrefixSet(&b, p.table, "allowed_dst", p.allowedDestinations)
	writePrefixSet(&b, p.table, "local_real", reals)
	writePrefixSet(&b, p.table, "local_virtual", virtuals)
	writePrefixSet(&b, p.table, "local_virtual_mode_real", localVirtualModeReals)
	writePrefixSet(&b, p.table, "remote_real", remoteReal)
	writePrefixSet(&b, p.table, "remote_virtual", remoteVirtual)

	// DNAT every local virtual prefix. This serves both inbound virtual-site
	// packets and tporter connections to virtual access grant addresses.
	fmt.Fprintf(&b, "flush chain ip %s dnat_chain\n", p.table)
	if len(virtuals) > 0 {
		fmt.Fprintf(&b, "add rule ip %s dnat_chain iifname %q ip daddr { %s } counter dnat ip prefix to ip daddr map { %s }\n",
			p.table, p.tunName, joinPrefixes(virtuals), strings.Join(dnatMap, ", "))
	}

	// Tporter traffic is SNATed to the gateway LAN address. Virtual-mode site
	// traffic is SNATed host-for-host into this site's virtual prefix, no matter
	// whether the destination site uses real or virtual mode.
	fmt.Fprintf(&b, "flush chain ip %s snat_chain\n", p.table)
	fmt.Fprintf(&b, "add rule ip %s snat_chain ip saddr @active_src oifname %q counter snat to %s\n",
		p.table, p.lanIface, p.snatAddress)
	if len(localVirtualModeReals) > 0 {
		fmt.Fprintf(&b, "add rule ip %s snat_chain iifname %q oifname %q ip saddr @local_virtual_mode_real counter snat ip prefix to ip saddr map { %s }\n",
			p.table, p.lanIface, p.tunName, strings.Join(snatMap, ", "))
	}
	return b.String(), nil
}

func writePrefixSet(b *strings.Builder, table, set string, prefixes []netip.Prefix) {
	fmt.Fprintf(b, "flush set ip %s %s\n", table, set)
	if len(prefixes) == 0 {
		return
	}
	fmt.Fprintf(b, "add element ip %s %s { %s }\n", table, set, joinPrefixes(prefixes))
}

func renderActiveSources(table string, addrs []netip.Addr) string {
	var b strings.Builder
	writeAddrSet(&b, table, "active_src", normalizeActiveSources(addrs))
	return b.String()
}

func normalizeActiveSources(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.Is4() {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

func writeAddrSet(b *strings.Builder, table, set string, addrs []netip.Addr) {
	fmt.Fprintf(b, "flush set ip %s %s\n", table, set)
	if len(addrs) == 0 {
		return
	}
	parts := make([]string, len(addrs))
	for i, addr := range addrs {
		parts[i] = addr.String()
	}
	fmt.Fprintf(b, "add element ip %s %s { %s }\n", table, set, strings.Join(parts, ", "))
}

func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		parts[i] = prefix.String()
	}
	return strings.Join(parts, ", ")
}

func sortPrefixes(prefixes []netip.Prefix) {
	sort.Slice(prefixes, func(i, j int) bool {
		if cmp := prefixes[i].Addr().Compare(prefixes[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
}
