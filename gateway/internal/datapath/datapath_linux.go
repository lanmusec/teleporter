//go:build linux

package datapath

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/lanmusec/teleporter/gateway/internal/acl"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayaddr"
)

const (
	defaultTable = "tpgw"
	ipForward    = "/proc/sys/net/ipv4/ip_forward"
)

type linuxDataPlane struct {
	log   *slog.Logger
	cfg   Config
	dev   *os.File
	table string

	writeMu sync.Mutex
	routeMu sync.Mutex
	routes  map[netip.Addr]struct{}
	// siteRoutes are remote site wire prefixes (real or virtual by endpoint
	// mode) routed into the TUN. They are deleted when a site is removed and
	// on Close.
	siteRoutes map[netip.Prefix]struct{}

	// accessGrantACLRules classifies compiled ACL rule labels whose destination is
	// an access-grant /32. AccessGrantACLCounters uses it to aggregate nftables counters.
	aclMu               sync.Mutex
	accessGrantACLRules map[string]accessGrantACLRule

	closed bool
}

// New opens the TUN and installs an empty nftables base table. Apply adds the
// center mappings, client bindings and ACL.
func New(cfg Config, log *slog.Logger) (DataPlane, error) {
	if log == nil {
		log = slog.Default()
	}
	if cfg.TunName == "" || cfg.LanIface == "" {
		return nil, errors.New("tun name and lan interface are required")
	}
	if cfg.MTU < 576 || cfg.MTU > 9000 {
		return nil, fmt.Errorf("invalid MTU %d", cfg.MTU)
	}
	if cfg.Table == "" {
		cfg.Table = defaultTable
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("nft is required: %w", err)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return nil, fmt.Errorf("iproute2 is required: %w", err)
	}
	if b, err := os.ReadFile(ipForward); err != nil {
		return nil, fmt.Errorf("read ip_forward: %w", err)
	} else if strings.TrimSpace(string(b)) != "1" {
		return nil, errors.New("net.ipv4.ip_forward is not 1; enable it before starting tgateway")
	}
	if cfg.SnatAddress == "" {
		addr, err := lanIPv4(cfg.LanIface)
		if err != nil {
			return nil, err
		}
		cfg.SnatAddress = addr.String()
	}
	if addr, err := netip.ParseAddr(cfg.SnatAddress); err != nil || !addr.Is4() {
		return nil, fmt.Errorf("snat_address %q is not IPv4", cfg.SnatAddress)
	}
	if cfg.JournalPath != "" {
		if err := recoverJournal(context.Background(), cfg.JournalPath, log); err != nil {
			return nil, err
		}
	}
	if out, err := exec.Command("ip", "link", "show", cfg.TunName).CombinedOutput(); err == nil {
		return nil, fmt.Errorf("TUN %s already exists: %s", cfg.TunName, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("nft", "list", "table", "ip", cfg.Table).CombinedOutput(); err == nil {
		return nil, fmt.Errorf("nft table ip %s already exists: %s", cfg.Table, strings.TrimSpace(string(out)))
	}
	if cfg.JournalPath != "" {
		if err := writeJournal(cfg.JournalPath, datapathJournal{TunName: cfg.TunName, Table: cfg.Table}); err != nil {
			return nil, err
		}
	}

	dev, err := createRawTUN(cfg.TunName)
	if err != nil {
		return nil, err
	}
	dp := &linuxDataPlane{
		log: log, cfg: cfg, dev: dev, table: cfg.Table,
		routes: make(map[netip.Addr]struct{}), siteRoutes: make(map[netip.Prefix]struct{}),
	}
	ok := false
	defer func() {
		if !ok {
			_ = dp.Close()
		}
	}()
	if err := runCmd(context.Background(), "ip", "link", "set", "dev", cfg.TunName, "up", "mtu", fmt.Sprint(cfg.MTU)); err != nil {
		return nil, err
	}
	if err := dp.installBase(context.Background()); err != nil {
		return nil, err
	}
	ok = true
	return dp, nil
}

// PreflightPrefixNAT verifies both nftables syntax and kernel support for the
// prefix SNAT/DNAT maps used by virtual site mode. It uses a short-lived probe
// table so the gateway can refuse to advertise site-mesh-virtual-v1 instead of
// failing later while installing policy.
func PreflightPrefixNAT(ctx context.Context) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft is required for virtual site mode: %w", err)
	}
	table := defaultTable + "_pfxnat_probe"
	// The probe table name is reserved for this check. Remove a stale copy left
	// by a crash, then verify the kernel accepts the exact map syntax.
	_, _ = exec.CommandContext(ctx, "nft", "delete", "table", "ip", table).CombinedOutput()
	script := prefixNATProbeScript(table)
	if err := runNftCheck(ctx, script); err != nil {
		return fmt.Errorf("prefix NAT syntax check: %w", err)
	}
	if err := runNft(ctx, script); err != nil {
		return fmt.Errorf("prefix NAT kernel support check: %w", err)
	}
	if out, err := exec.CommandContext(ctx, "nft", "delete", "table", "ip", table).CombinedOutput(); err != nil {
		return fmt.Errorf("prefix NAT probe cleanup: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func prefixNATProbeScript(table string) string {
	return fmt.Sprintf(`table ip %s {
  chain postrouting_probe {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 192.0.2.0/24 counter snat ip prefix to ip saddr map { 192.0.2.0/24 : 198.51.100.0/24 }
  }
  chain prerouting_probe {
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr 198.51.100.0/24 counter dnat ip prefix to ip daddr map { 198.51.100.0/24 : 192.0.2.0/24 }
  }
}`, table)
}

func (d *linuxDataPlane) IfName() string { return d.cfg.TunName }

func (d *linuxDataPlane) Read(p []byte) (int, error) { return d.dev.Read(p) }

func (d *linuxDataPlane) Write(p []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_, err := d.dev.Write(p)
	return err
}

func (d *linuxDataPlane) installBase(ctx context.Context) error {
	return runNft(ctx, renderBase(d.table, d.cfg.TunName, d.cfg.LanIface, d.cfg.MTU))
}

func (d *linuxDataPlane) Apply(ctx context.Context, policy Policy) error {
	mappings := policy.Mappings
	if len(mappings) == 0 {
		return errors.New("no overlay prefix mappings")
	}
	pairs := make([]prefixMapping, 0, len(mappings))
	reals := make([]netip.Prefix, 0, len(mappings))
	virtuals := make([]netip.Prefix, 0, len(mappings))
	seenReal := make(map[netip.Prefix]struct{}, len(mappings))
	seenVirtual := make(map[netip.Prefix]struct{}, len(mappings))
	for _, m := range mappings {
		if m == nil {
			continue
		}
		real, err := netip.ParsePrefix(m.GetRealPrefix())
		if err != nil {
			return fmt.Errorf("real prefix %q: %w", m.GetRealPrefix(), err)
		}
		virtual, err := netip.ParsePrefix(m.GetVirtualPrefix())
		if err != nil {
			return fmt.Errorf("virtual prefix %q: %w", m.GetVirtualPrefix(), err)
		}
		real, err = overlayaddr.NormalizeReal("real", real)
		if err != nil {
			return err
		}
		virtual, err = overlayaddr.NormalizeVirtual("virtual", virtual)
		if err != nil {
			return err
		}
		if _, err := overlayaddr.MapPrefix(real, virtual); err != nil {
			return err
		}
		if _, ok := seenReal[real]; ok {
			return fmt.Errorf("duplicate real prefix %s", real)
		}
		if _, ok := seenVirtual[virtual]; ok {
			return fmt.Errorf("duplicate virtual prefix %s", virtual)
		}
		seenReal[real] = struct{}{}
		seenVirtual[virtual] = struct{}{}
		pairs = append(pairs, prefixMapping{real: real, virtual: virtual})
		reals = append(reals, real)
		virtuals = append(virtuals, virtual)
	}
	if len(pairs) == 0 {
		return errors.New("no usable overlay prefix mappings")
	}
	sortPrefixes(reals)
	sortPrefixes(virtuals)
	sort.Slice(pairs, func(i, j int) bool {
		if cmp := pairs[i].real.Addr().Compare(pairs[j].real.Addr()); cmp != 0 {
			return cmp < 0
		}
		return pairs[i].real.Bits() < pairs[j].real.Bits()
	})

	localPrefixes, err := normalizeLocalPrefixes(policy.LocalPrefixes, pairs)
	if err != nil {
		return err
	}
	if len(policy.Sites) > 0 && len(localPrefixes) == 0 {
		return errors.New("remote site prefixes require validated local site modes")
	}

	active := make([]netip.Addr, 0, len(policy.Clients))
	for _, c := range policy.Clients {
		if c == nil || c.GetVirtualIp() == "" {
			continue
		}
		addr, err := netip.ParseAddr(c.GetVirtualIp())
		if err != nil || !addr.Is4() {
			continue
		}
		active = append(active, addr.Unmap())
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Less(active[j]) })

	sitePrefixes, err := normalizeSitePrefixes(policy.Sites, reals, virtuals, active)
	if err != nil {
		return err
	}

	realAccessGrants, err := enabledRealAccessGrants(policy.AccessGrants, pairs)
	if err != nil {
		return err
	}
	allowedDestinations := append([]netip.Prefix(nil), virtuals...)
	for _, addr := range realAccessGrants {
		allowedDestinations = append(allowedDestinations, netip.PrefixFrom(addr, 32))
	}
	sortPrefixes(allowedDestinations)

	compiled, err := acl.Compile(d.table, policy.ACL, policy.Clients, allowedDestinations, time.Now())
	if err != nil {
		return fmt.Errorf("compile ACL: %w", err)
	}

	script, err := renderPolicy(policyRender{
		table:               d.table,
		tunName:             d.cfg.TunName,
		lanIface:            d.cfg.LanIface,
		snatAddress:         d.cfg.SnatAddress,
		pairs:               pairs,
		local:               localPrefixes,
		sites:               sitePrefixes,
		active:              active,
		allowedDestinations: allowedDestinations,
		aclRules:            compiled.Rules,
	})
	if err != nil {
		return err
	}
	// Sets, maps and dynamic chains change in one nft transaction. A failed
	// transaction leaves the previous mode fully installed, never a half-switch.
	if err := runNft(ctx, script); err != nil {
		return &ApplyError{Stage: StageNft, Err: err}
	}
	d.setAccessGrantACLRules(compiled.Rules, policy.AccessGrants)
	if err := d.syncRoutes(ctx, active, sitePrefixes); err != nil {
		return &ApplyError{Stage: StageRoute, Err: err}
	}
	d.log.Info("datapath policy applied",
		"prefixes", len(virtuals), "real_access_grants", len(realAccessGrants), "clients", len(active),
		"local_site_prefixes", len(localPrefixes), "sites", len(policy.Sites),
		"site_wire_prefixes", len(sitePrefixes),
		"acl_allow", compiled.AllowRules, "acl_deny", compiled.DenyRules)
	return nil
}

func (d *linuxDataPlane) syncRoutes(ctx context.Context, active []netip.Addr, sites []sitePlan) error {
	want := make(map[netip.Addr]struct{}, len(active))
	for _, addr := range active {
		want[addr] = struct{}{}
	}
	wantSites := make(map[netip.Prefix]struct{}, len(sites))
	for _, site := range sites {
		wantSites[site.prefix] = struct{}{}
	}
	d.routeMu.Lock()
	defer d.routeMu.Unlock()
	for addr := range d.routes {
		if _, ok := want[addr]; ok {
			continue
		}
		if out, err := exec.CommandContext(ctx, "ip", "-4", "route", "del", addr.String()+"/32", "dev", d.cfg.TunName).CombinedOutput(); err != nil {
			d.log.Warn("remove stale client route failed", "vip", addr.String(), "out", strings.TrimSpace(string(out)))
		}
		delete(d.routes, addr)
	}
	for _, addr := range active {
		if _, ok := d.routes[addr]; ok {
			continue
		}
		if out, err := exec.CommandContext(ctx, "ip", "-4", "route", "replace", addr.String()+"/32", "dev", d.cfg.TunName).CombinedOutput(); err != nil {
			return fmt.Errorf("add client route %s: %w: %s", addr, err, strings.TrimSpace(string(out)))
		}
		d.routes[addr] = struct{}{}
	}

	// Remove every wire route that is no longer wanted before adding new ones.
	// For a mode switch this withdraws the old real/virtual path first, so there
	// is never a route for both modes of the same pair.
	for prefix := range d.siteRoutes {
		if _, ok := wantSites[prefix]; ok {
			continue
		}
		if out, err := exec.CommandContext(ctx, "ip", "-4", "route", "del", prefix.String(), "dev", d.cfg.TunName).CombinedOutput(); err != nil {
			if !strings.Contains(string(out), "No such process") {
				return fmt.Errorf("remove stale site route %s: %w: %s", prefix, err, strings.TrimSpace(string(out)))
			}
		}
		delete(d.siteRoutes, prefix)
	}

	var added []netip.Prefix
	for _, site := range sites {
		prefix := site.prefix
		if _, ok := d.siteRoutes[prefix]; ok {
			continue
		}
		if out, err := exec.CommandContext(ctx, "ip", "-4", "route", "replace", prefix.String(), "dev", d.cfg.TunName).CombinedOutput(); err != nil {
			// Roll back the site routes added in this Apply and leave the
			// datapath fail-closed; the gateway stays not ready and retries.
			for _, addedPrefix := range added {
				_, _ = exec.CommandContext(ctx, "ip", "-4", "route", "del", addedPrefix.String(), "dev", d.cfg.TunName).CombinedOutput()
				delete(d.siteRoutes, addedPrefix)
			}
			return fmt.Errorf("add site route %s: %w: %s", prefix, err, strings.TrimSpace(string(out)))
		}
		d.siteRoutes[prefix] = struct{}{}
		added = append(added, prefix)
	}
	return nil
}

// setAccessGrantACLRules records which compiled rules are access-grant ACL rules. Only
// rules whose exact /32 destination is an enabled access grant are classified; ACL
// rules for tporter virtual prefixes remain untracked.
func (d *linuxDataPlane) setAccessGrantACLRules(rules []acl.Rule, accessGrants []*proto.OverlayGatewayAccessGrant) {
	classified := classifyAccessGrantACLRules(rules, accessGrants)
	d.aclMu.Lock()
	d.accessGrantACLRules = classified
	d.aclMu.Unlock()
}

// AccessGrantACLCounters reads nftables per-rule counters for access-grant ACL rules. The
// nft counter is reset whenever the dynamic chain is rebuilt; callers treat a
// decrease as a reset rather than negative traffic.
func (d *linuxDataPlane) AccessGrantACLCounters(ctx context.Context) ([]AccessGrantACLHit, error) {
	d.aclMu.Lock()
	rules := make(map[string]accessGrantACLRule, len(d.accessGrantACLRules))
	for label, rule := range d.accessGrantACLRules {
		rules[label] = rule
	}
	d.aclMu.Unlock()
	if len(rules) == 0 {
		return nil, nil
	}

	out, err := exec.CommandContext(ctx, "nft", "-j", "list", "chain", "ip", d.table, "acl_dynamic").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft list acl counters: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseAccessGrantACLCounters(out, rules)
}

func (d *linuxDataPlane) Close() error {
	if d == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d.routeMu.Lock()
	routes := make([]netip.Addr, 0, len(d.routes))
	for addr := range d.routes {
		routes = append(routes, addr)
	}
	siteRoutes := make([]netip.Prefix, 0, len(d.siteRoutes))
	for prefix := range d.siteRoutes {
		siteRoutes = append(siteRoutes, prefix)
	}
	d.routes = nil
	d.siteRoutes = nil
	d.routeMu.Unlock()
	for _, addr := range routes {
		_, _ = exec.CommandContext(ctx, "ip", "-4", "route", "del", addr.String()+"/32", "dev", d.cfg.TunName).CombinedOutput()
	}
	for _, prefix := range siteRoutes {
		_, _ = exec.CommandContext(ctx, "ip", "-4", "route", "del", prefix.String(), "dev", d.cfg.TunName).CombinedOutput()
	}
	if d.table != "" {
		_, _ = exec.CommandContext(ctx, "nft", "delete", "table", "ip", d.table).CombinedOutput()
	}
	if d.dev != nil {
		_ = d.dev.Close()
		d.dev = nil
	}
	if d.cfg.TunName != "" {
		_, _ = exec.CommandContext(ctx, "ip", "link", "del", d.cfg.TunName).CombinedOutput()
	}
	if d.cfg.JournalPath != "" {
		_ = os.Remove(d.cfg.JournalPath)
	}
	return nil
}

type datapathJournal struct {
	TunName string `json:"tun_name"`
	Table   string `json:"table"`
}

func writeJournal(path string, j datapathJournal) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("write datapath journal: %w", err)
	}
	return nil
}

// CleanupJournal removes resources recorded in a datapath journal. Callers
// must ensure the tgateway service is stopped first.
func CleanupJournal(ctx context.Context, path string, log *slog.Logger) error {
	return recoverJournal(ctx, path, log)
}

func recoverJournal(ctx context.Context, path string, log *slog.Logger) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read datapath journal: %w", err)
	}
	var j datapathJournal
	if err := json.Unmarshal(b, &j); err != nil {
		return fmt.Errorf("corrupt datapath journal %s: %w", path, err)
	}
	if j.TunName == "" || j.Table == "" {
		return fmt.Errorf("invalid datapath journal %s", path)
	}
	log.Warn("cleaning up stale datapath resources", "tun", j.TunName, "table", j.Table)
	_, _ = exec.CommandContext(ctx, "nft", "delete", "table", "ip", j.Table).CombinedOutput()
	_, _ = exec.CommandContext(ctx, "ip", "link", "del", j.TunName).CombinedOutput()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func createRawTUN(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

func lanIPv4(iface string) (netip.Addr, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("lan_iface %q: %w", iface, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipnet.IP)
		if ok && addr.Is4() {
			return addr.Unmap(), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("lan_iface %q has no IPv4 address", iface)
}

func runCmd(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runNft(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runNftCheck(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft check: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
