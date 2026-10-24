package platform

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/routing"
)

// This file contains locale-independent parsing for the OS network tools. The
// parsers are pure so they can be tested on every platform.

// parseBSD prefix accepts both "10.1.2.0/24" and the collapsed forms printed
// by macOS netstat ("10.1.2/24", classful "10", "169.254", host "10.1.2.3").
// Non-classful prefixes always include the /length suffix on macOS, so the
// octet count of a suffix-less destination determines its classful length.
func parseBSDPrefix(text string) (netip.Prefix, bool) {
	text = strings.TrimSpace(text)
	if text == "" || text == "default" {
		return netip.Prefix{}, false
	}
	host := text
	bits := -1
	if strings.Contains(text, "/") {
		var bitsText string
		host, bitsText, _ = strings.Cut(text, "/")
		if _, err := fmt.Sscanf(bitsText, "%d", &bits); err != nil || bits < 0 || bits > 32 {
			return netip.Prefix{}, false
		}
	}
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Prefix{}, false
	}
	if bits < 0 {
		bits = len(parts) * 8
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	addr, err := netip.ParseAddr(strings.Join(parts, "."))
	if err != nil || !addr.Is4() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

// parseNetstatRoutes parses `netstat -rn -f inet` output from macOS/BSD.
func parseNetstatRoutes(out string) []routing.ExistingRoute {
	var routes []routing.ExistingRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		prefix, ok := parseBSDPrefix(fields[0])
		if !ok {
			continue
		}
		iface := fields[3]
		if iface == "" || strings.HasPrefix(iface, "Expire") {
			continue
		}
		routes = append(routes, routing.ExistingRoute{Prefix: prefix, Iface: iface})
	}
	return routes
}

func maskBits(mask netip.Addr) (int, bool) {
	if !mask.Is4() {
		return 0, false
	}
	b := mask.As4()
	bits := 0
	zeroSeen := false
	for _, octet := range b {
		for i := 7; i >= 0; i-- {
			if octet&(1<<i) != 0 {
				if zeroSeen {
					return 0, false
				}
				bits++
			} else {
				zeroSeen = true
			}
		}
	}
	return bits, true
}

// parseRoutePrintRoutes parses `route print -4` output from Windows. It ignores
// localized header text and reads only the numeric destination, netmask, and
// interface columns.
func parseRoutePrintRoutes(out string) []routing.ExistingRoute {
	var routes []routing.ExistingRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		dest, err := netip.ParseAddr(fields[0])
		if err != nil || !dest.Is4() {
			continue
		}
		mask, err := netip.ParseAddr(fields[1])
		if err != nil || !mask.Is4() {
			continue
		}
		bits, ok := maskBits(mask)
		if !ok {
			continue
		}
		iface, err := netip.ParseAddr(fields[3])
		if err != nil || !iface.Is4() {
			continue
		}
		routes = append(routes, routing.ExistingRoute{
			Prefix: netip.PrefixFrom(dest, bits).Masked(),
			Iface:  iface.String(),
		})
	}
	return routes
}

// parseIPRouteOutput parses `ip -4 route show` output from Linux.
func parseIPRouteOutput(out string) []routing.ExistingRoute {
	var routes []routing.ExistingRoute
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "default" || fields[0] == "unreachable" || fields[0] == "blackhole" {
			continue
		}
		prefix, ok := parseIPRoutePrefix(fields[0])
		if !ok {
			continue
		}
		iface := ""
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				iface = fields[i+1]
				break
			}
		}
		if iface == "" {
			continue
		}
		routes = append(routes, routing.ExistingRoute{Prefix: prefix, Iface: iface})
	}
	return routes
}

func parseIPRoutePrefix(text string) (netip.Prefix, bool) {
	if strings.Contains(text, "/") {
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || !addr.Is4() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, 32), true
}

// resolvedLink is one link entry from `resolvectl dns`.
type resolvedLink struct {
	Index   int
	Name    string
	Servers []string
	Global  bool
}

var resolvectlLinkRE = regexp.MustCompile(`^Link\s+(\d+)\s+\((.+)\):\s*(.*)$`)

// parseResolvectlDNS parses `resolvectl dns` output.
func parseResolvectlDNS(out string) []resolvedLink {
	var links []resolvedLink
	global := resolvedLink{Global: true}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "Global:") {
			global.Servers = append(global.Servers, strings.Fields(strings.TrimPrefix(trimmed, "Global:"))...)
			continue
		}
		if m := resolvectlLinkRE.FindStringSubmatch(trimmed); m != nil {
			var index int
			if _, err := fmt.Sscanf(m[1], "%d", &index); err != nil {
				continue
			}
			links = append(links, resolvedLink{Index: index, Name: m[2], Servers: strings.Fields(m[3])})
			continue
		}
		if len(links) > 0 && (line[0] == ' ' || line[0] == '\t') {
			last := &links[len(links)-1]
			last.Servers = append(last.Servers, strings.Fields(trimmed)...)
		}
	}
	if len(global.Servers) > 0 {
		links = append([]resolvedLink{global}, links...)
	}
	return links
}

// parseResolvConf extracts IPv4 nameservers from resolv.conf formatted text.
func parseResolvConf(content string) []netip.AddrPort {
	var servers []netip.AddrPort
	for _, line := range strings.Split(content, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || !addr.Is4() {
			continue
		}
		servers = append(servers, netip.AddrPortFrom(addr, 53))
	}
	return servers
}

// parseScutilDNS extracts IPv4 nameservers from `scutil --dns` output.
func parseScutilDNS(out string) []netip.AddrPort {
	var servers []netip.AddrPort
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "nameserver[") {
			continue
		}
		_, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || !addr.Is4() {
			continue
		}
		servers = append(servers, netip.AddrPortFrom(addr, 53))
	}
	return servers
}

// parseNetworkServiceList parses `networksetup -listallnetworkservices` and
// drops disabled services. The "asterisk denotes disabled" banner is localized
// but always contains the literal "(*)", so it is skipped language-independently.
func parseNetworkServiceList(out string) []string {
	var services []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, "(*)") || strings.Contains(line, "denotes that a network service is disabled") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services
}

// parseNetworksetupDNS parses `networksetup -getdnsservers <service>`. Only
// address-shaped lines are accepted so the localized "no DNS servers" message
// is never mistaken for a DNS server.
func parseNetworksetupDNS(out string) []string {
	var servers []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, err := netip.ParseAddr(line); err != nil {
			continue
		}
		servers = append(servers, line)
	}
	return servers
}

// winDNSEntry is one address family of a Windows adapter's DNS configuration.
type winDNSEntry struct {
	Index   int
	Alias   string
	Family  int // 4 or 6
	Servers []string
}

// parseGetDnsClientCSV parses the fixed PowerShell DNS snapshot query.
func parseGetDnsClientCSV(out string) ([]winDNSEntry, error) {
	reader := csv.NewReader(strings.NewReader(out))
	reader.FieldsPerRecord = -1
	rows, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse DNS snapshot: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	indexCol, aliasCol, familyCol, serversCol := -1, -1, -1, -1
	for i, name := range rows[0] {
		switch strings.TrimSpace(name) {
		case "InterfaceIndex":
			indexCol = i
		case "InterfaceAlias":
			aliasCol = i
		case "AddressFamily":
			familyCol = i
		case "Servers":
			serversCol = i
		}
	}
	if indexCol < 0 || aliasCol < 0 || familyCol < 0 || serversCol < 0 {
		return nil, fmt.Errorf("unexpected DNS snapshot header %q", strings.Join(rows[0], ","))
	}
	var entries []winDNSEntry
	for _, row := range rows[1:] {
		if len(row) <= max(indexCol, aliasCol, familyCol, serversCol) {
			continue
		}
		var index int
		if _, err := fmt.Sscanf(strings.TrimSpace(row[indexCol]), "%d", &index); err != nil || index <= 0 {
			continue
		}
		family := 0
		switch strings.TrimSpace(row[familyCol]) {
		case "2", "4", "IPv4":
			family = 4
		case "23", "6", "IPv6":
			family = 6
		default:
			continue
		}
		var servers []string
		for _, server := range strings.Split(row[serversCol], ";") {
			server = strings.TrimSpace(server)
			if server != "" {
				servers = append(servers, server)
			}
		}
		entries = append(entries, winDNSEntry{
			Index:   index,
			Alias:   strings.TrimSpace(row[aliasCol]),
			Family:  family,
			Servers: dedupeStrings(servers),
		})
	}
	return entries, nil
}

// dnsAdapterKey identifies one address family of a Windows adapter.
type dnsAdapterKey struct {
	index  int
	family int
}

// dnsRestoreDecision is the outcome of comparing one DNS record with its
// original value during restore.
type dnsRestoreDecision int

const (
	// dnsRestoreApply means the helper's value is still in place and the
	// original value must be written back.
	dnsRestoreApply dnsRestoreDecision = iota
	// dnsRestoreAlreadyDone means a previous (possibly interrupted) restore
	// already wrote the original value back.
	dnsRestoreAlreadyDone
	// dnsRestoreConflict means the value was changed by someone else; it is
	// reported and never overwritten.
	dnsRestoreConflict
)

// classifyDNSRestore makes restore idempotent. Restore can be retried after a
// partial failure (for example, one adapter restored and the next one failed),
// so seeing the original value again is success, not an external conflict.
func classifyDNSRestore(current, expected, original []string) dnsRestoreDecision {
	if sameServers(current, expected) {
		return dnsRestoreApply
	}
	if sameServers(current, original) {
		return dnsRestoreAlreadyDone
	}
	return dnsRestoreConflict
}

// parseWinDNSRecord decodes adapter:<index>:<family>=<servers>. An empty server
// list (cleared IPv6 DNS) is encoded as "-" because parseDNSRecord rejects an
// empty value.
func parseWinDNSRecord(record string) (dnsAdapterKey, []string, bool) {
	name, value, ok := parseDNSRecord(record)
	if !ok {
		return dnsAdapterKey{}, nil, false
	}
	var index, family int
	if _, err := fmt.Sscanf(name, "adapter:%d:%d", &index, &family); err != nil {
		return dnsAdapterKey{}, nil, false
	}
	if index <= 0 || (family != 4 && family != 6) {
		return dnsAdapterKey{}, nil, false
	}
	if value == "-" {
		return dnsAdapterKey{index: index, family: family}, nil, true
	}
	return dnsAdapterKey{index: index, family: family}, dedupeStrings(strings.Split(value, ",")), true
}

// rewriteResolvConf replaces every active nameserver line with the fake DNS
// address and preserves search domains and other directives. The original
// content is kept in the journal snapshot for an exact restore.
func rewriteResolvConf(content, dns string) string {
	lines := strings.Split(content, "\n")
	var out []string
	replaced := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 && fields[0] == "nameserver" {
			if !replaced {
				out = append(out, "nameserver "+dns)
				replaced = true
			}
			continue
		}
		out = append(out, line)
	}
	if !replaced {
		out = append([]string{"nameserver " + dns}, out...)
	}
	return strings.Join(out, "\n") + "\n"
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

// sameServers compares DNS server lists as an unordered set.
func sameServers(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, item := range in {
			item = strings.ToLower(strings.TrimSpace(item))
			if item != "" {
				out = append(out, item)
			}
		}
		sort.Strings(out)
		return out
	}
	na, nb := norm(a), norm(b)
	if len(na) != len(nb) {
		return false
	}
	for i := range na {
		if na[i] != nb[i] {
			return false
		}
	}
	return true
}

// localIPv4Prefixes returns connected IPv4 prefixes except the TUN interface.
func localIPv4Prefixes(exclude string) ([]netip.Prefix, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, iface := range ifaces {
		if iface.Name == exclude || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok || !ip.Is4() {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 {
				continue
			}
			prefixes = append(prefixes, netip.PrefixFrom(ip, ones).Masked())
		}
	}
	return prefixes, nil
}

func prefixesToStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

func stringsToPrefixes(values []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		out = append(out, p.Masked())
	}
	return out
}

func decodeSnapshot[T any](snapshot any, out *T) error {
	var raw []byte
	switch value := snapshot.(type) {
	case json.RawMessage:
		raw = value
	case []byte:
		raw = value
	default:
		return errors.New("net-helper snapshot has an unexpected type")
	}
	if len(raw) == 0 {
		return errors.New("net-helper snapshot is empty")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode net-helper snapshot: %w", err)
	}
	return nil
}

func parseDNSRecord(record string) (name, expected string, ok bool) {
	i := strings.LastIndex(record, "=")
	if i <= 0 || i == len(record)-1 {
		return "", "", false
	}
	return record[:i], record[i+1:], true
}

func dedupeAddrPorts(in []netip.AddrPort) []netip.AddrPort {
	seen := make(map[netip.AddrPort]struct{}, len(in))
	out := make([]netip.AddrPort, 0, len(in))
	for _, addr := range in {
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}
