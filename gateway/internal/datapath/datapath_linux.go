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
	dp := &linuxDataPlane{log: log, cfg: cfg, dev: dev, table: cfg.Table, routes: make(map[netip.Addr]struct{})}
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

func (d *linuxDataPlane) IfName() string { return d.cfg.TunName }

func (d *linuxDataPlane) Read(p []byte) (int, error) { return d.dev.Read(p) }

func (d *linuxDataPlane) Write(p []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_, err := d.dev.Write(p)
	return err
}

func (d *linuxDataPlane) installBase(ctx context.Context) error {
	script := fmt.Sprintf(`table ip %[1]s {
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
  chain acl_dynamic {
  }
  chain acl {
    type filter hook prerouting priority raw; policy accept;
    iifname "%[2]s" ip saddr != @active_src counter drop comment "deny-unbound-src"
    iifname "%[2]s" jump acl_dynamic
    iifname "%[2]s" ip daddr != @allowed_dst counter drop comment "deny-unmapped-dst"
    iifname "%[2]s" counter drop comment "acl-default"
  }
  chain dnat_chain {
    type nat hook prerouting priority dstnat; policy accept;
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    ct state established,related counter accept
    iifname "%[2]s" oifname "%[3]s" counter accept
    iifname "%[3]s" oifname "%[2]s" counter drop comment "deny-new-inbound"
  }
  chain mss {
    type filter hook forward priority mangle; policy accept;
    iifname "%[2]s" tcp flags syn tcp option maxseg size set %[4]d
  }
  chain snat_chain {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr @active_src oifname "%[3]s" counter snat to %[5]s
  }
}`, d.table, d.cfg.TunName, d.cfg.LanIface, d.cfg.MTU-40, d.cfg.SnatAddress)
	return runNft(ctx, script)
}

func (d *linuxDataPlane) Apply(ctx context.Context, mappings []*proto.OverlayPrefixMapping, clients []*proto.OverlayClientBinding, rules []*proto.OverlayAclRule) error {
	if len(mappings) == 0 {
		return errors.New("no overlay prefix mappings")
	}
	virtuals := make([]netip.Prefix, 0, len(mappings))
	var mapElements []string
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
		virtuals = append(virtuals, virtual)
		mapElements = append(mapElements, fmt.Sprintf("%s : %s", virtual, real))
	}
	sort.Slice(virtuals, func(i, j int) bool { return virtuals[i].String() < virtuals[j].String() })

	active := make([]netip.Addr, 0, len(clients))
	for _, c := range clients {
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

	compiled, err := acl.Compile(d.table, rules, clients, virtuals, time.Now())
	if err != nil {
		return fmt.Errorf("compile ACL: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "flush set ip %s allowed_dst\n", d.table)
	if len(virtuals) > 0 {
		parts := make([]string, len(virtuals))
		for i, p := range virtuals {
			parts[i] = p.String()
		}
		fmt.Fprintf(&b, "add element ip %s allowed_dst { %s }\n", d.table, strings.Join(parts, ", "))
	}
	fmt.Fprintf(&b, "flush set ip %s active_src\n", d.table)
	if len(active) > 0 {
		parts := make([]string, len(active))
		for i, a := range active {
			parts[i] = a.String()
		}
		fmt.Fprintf(&b, "add element ip %s active_src { %s }\n", d.table, strings.Join(parts, ", "))
	}
	fmt.Fprintf(&b, "flush chain ip %s acl_dynamic\n", d.table)
	for _, rule := range compiled.Rules {
		b.WriteString(rule.Line)
		b.WriteByte('\n')
	}
	if len(mapElements) == 0 {
		return errors.New("no usable overlay prefix mappings")
	}
	fmt.Fprintf(&b, "flush chain ip %s dnat_chain\n", d.table)
	fmt.Fprintf(&b, "add rule ip %s dnat_chain iifname %q ip daddr @allowed_dst counter dnat ip prefix to ip daddr map { %s }\n",
		d.table, d.cfg.TunName, strings.Join(mapElements, ", "))
	if err := runNft(ctx, b.String()); err != nil {
		return err
	}
	if err := d.syncRoutes(ctx, active); err != nil {
		return err
	}
	d.log.Info("datapath policy applied",
		"prefixes", len(virtuals), "clients", len(active),
		"acl_allow", compiled.AllowRules, "acl_deny", compiled.DenyRules)
	return nil
}

func (d *linuxDataPlane) syncRoutes(ctx context.Context, active []netip.Addr) error {
	want := make(map[netip.Addr]struct{}, len(active))
	for _, addr := range active {
		want[addr] = struct{}{}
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
	return nil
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
	d.routes = nil
	d.routeMu.Unlock()
	for _, addr := range routes {
		_, _ = exec.CommandContext(ctx, "ip", "-4", "route", "del", addr.String()+"/32", "dev", d.cfg.TunName).CombinedOutput()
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
