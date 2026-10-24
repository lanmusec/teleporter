//go:build windows

package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/routing"
)

// The DNS snapshot is taken with a fixed PowerShell query so localized netsh
// output never has to be parsed. Fields are ASCII even when adapter aliases are
// localized; aliases are only used in diagnostics.
const winDNSQuery = `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; Get-DnsClientServerAddress | Select-Object InterfaceIndex,InterfaceAlias,AddressFamily,@{Name='Servers';Expression={$_.ServerAddresses -join ';'}} | ConvertTo-Csv -NoTypeInformation`

type winSnapshot struct {
	DNS []winDNSEntry `json:"dns"`
}

type winOps struct {
	runner     commandRunner
	netsh      string
	route      string
	powershell string
	ipconfig   string
}

func newOSOps() (osOps, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	system32 := filepath.Join(root, "System32")
	ops := &winOps{
		runner:     execRunner{},
		netsh:      filepath.Join(system32, "netsh.exe"),
		route:      filepath.Join(system32, "route.exe"),
		powershell: filepath.Join(system32, "WindowsPowerShell", "v1.0", "powershell.exe"),
		ipconfig:   filepath.Join(system32, "ipconfig.exe"),
	}
	tools := map[string]string{
		"netsh":      ops.netsh,
		"route":      ops.route,
		"powershell": ops.powershell,
		"ipconfig":   ops.ipconfig,
	}
	for name, path := range tools {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("required Windows network tool %s is unavailable at %s: %w", name, path, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("required Windows network tool %s at %s is not a file", name, path)
		}
	}
	return ops, nil
}

func (w *winOps) preflight(ctx context.Context) error {
	if !isPrivileged() {
		return errPermission("network capture")
	}
	if err := checkWintunDLL(); err != nil {
		return err
	}
	if _, err := w.runner.Run(ctx, w.route, "print", "-4"); err != nil {
		return fmt.Errorf("read routing table: %w", err)
	}
	if _, err := w.dnsEntries(ctx); err != nil {
		return err
	}
	return nil
}

func (w *winOps) snapshot(ctx context.Context) (any, error) {
	entries, err := w.dnsEntries(ctx)
	if err != nil {
		return nil, err
	}
	up := upInterfaceIndexes()
	managed := make([]winDNSEntry, 0, len(entries))
	for _, entry := range entries {
		if !up[entry.Index] || entry.Alias == tunName() {
			continue
		}
		managed = append(managed, entry)
	}
	if !hasIPv4Adapter(managed) {
		return nil, errDNSConflict("没有可设置 DNS 的活动网络适配器；请先连接网络")
	}
	sort.Slice(managed, func(i, j int) bool {
		if managed[i].Index != managed[j].Index {
			return managed[i].Index < managed[j].Index
		}
		return managed[i].Family < managed[j].Family
	})
	return winSnapshot{DNS: managed}, nil
}

func (w *winOps) upstreamDNS(ctx context.Context) ([]netip.AddrPort, error) {
	entries, err := w.dnsEntries(ctx)
	if err != nil {
		return nil, err
	}
	up := upInterfaceIndexes()
	var servers []netip.AddrPort
	for _, entry := range entries {
		if entry.Family != 4 || !up[entry.Index] || entry.Alias == tunName() {
			continue
		}
		for _, raw := range entry.Servers {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil || !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
				continue
			}
			servers = append(servers, netip.AddrPortFrom(addr, 53))
		}
	}
	servers = dedupeAddrPorts(servers)
	if len(servers) == 0 {
		return nil, errDNSConflict("无法确定系统上游 DNS；请先配置 IPv4 DNS")
	}
	return servers, nil
}

func (w *winOps) existingRoutes(ctx context.Context) ([]routing.ExistingRoute, error) {
	out, err := w.runner.Run(ctx, w.route, "print", "-4")
	if err != nil {
		return nil, fmt.Errorf("read routing table: %w", err)
	}
	routes := parseRoutePrintRoutes(string(out))
	mapRouteInterfaceNames(routes)
	return routes, nil
}

func (w *winOps) configureDevice(ctx context.Context, iface string) error {
	want := model.TUNPrefix.Addr()
	if !interfaceHasAddress(iface, want) {
		if _, err := w.runner.Run(ctx, w.netsh,
			"interface", "ipv4", "set", "address",
			"name="+iface, "source=static",
			"address="+want.String(), "mask=255.255.0.0", "gateway=none"); err != nil {
			return fmt.Errorf("assign TUN address: %w", err)
		}
	}
	if _, err := w.runner.Run(ctx, w.netsh,
		"interface", "ipv4", "set", "subinterface",
		"interface="+iface, fmt.Sprintf("mtu=%d", model.MTU), "store=active"); err != nil {
		return fmt.Errorf("set TUN MTU: %w", err)
	}
	return waitForInterfaceAddress(ctx, iface, want)
}

func (w *winOps) addRoute(ctx context.Context, iface string, prefix netip.Prefix) error {
	current, err := w.existingRoutes(ctx)
	if err != nil {
		return err
	}
	for _, route := range current {
		if route.Prefix != prefix {
			continue
		}
		if route.Iface == iface {
			// A previous partial apply or a route that survived the TUN close:
			// the desired route is already installed.
			return nil
		}
		return errRouteConflict("路由 " + prefix.String() + " 已由接口 " + route.Iface + " 使用")
	}
	if _, err := w.runner.Run(ctx, w.netsh,
		"interface", "ipv4", "add", "route",
		"prefix="+prefix.String(), "interface="+iface, "store=active"); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "already") {
			return errRouteConflict("路由 " + prefix.String() + " 已存在")
		}
		return fmt.Errorf("add route %s: %w", prefix, err)
	}
	return nil
}

func (w *winOps) deleteRoute(ctx context.Context, iface string, prefix netip.Prefix) error {
	current, err := w.existingRoutes(ctx)
	if err != nil {
		return err
	}
	ours, foreign := false, ""
	for _, route := range current {
		if route.Prefix != prefix {
			continue
		}
		if route.Iface == iface {
			ours = true
		} else if foreign == "" {
			foreign = route.Iface
		}
	}
	if !ours {
		if foreign != "" {
			return errRouteConflict("路由 " + prefix.String() + " 已指向接口 " + foreign + "，未删除")
		}
		// Matches isMissingRoute so rollback cleanup treats this as already gone.
		return fmt.Errorf("route %s on interface %s not found", prefix, iface)
	}
	if _, err := w.runner.Run(ctx, w.netsh,
		"interface", "ipv4", "delete", "route",
		"prefix="+prefix.String(), "interface="+iface, "store=active"); err != nil {
		return fmt.Errorf("delete route %s: %w", prefix, err)
	}
	return nil
}

func (w *winOps) applyDNS(ctx context.Context, snapshot any) ([]string, json.RawMessage, error) {
	var snap winSnapshot
	if err := decodeSnapshot(snapshot, &snap); err != nil {
		return nil, nil, err
	}
	var ipv4, ipv6 []winDNSEntry
	for _, entry := range snap.DNS {
		switch entry.Family {
		case 4:
			ipv4 = append(ipv4, entry)
		case 6:
			if len(entry.Servers) > 0 {
				ipv6 = append(ipv6, entry)
			}
		}
	}
	if len(ipv4) == 0 {
		return nil, nil, errDNSConflict("没有可设置 DNS 的活动 IPv4 适配器")
	}
	var applied []string
	for _, entry := range ipv4 {
		if err := w.setAdapterDNS(ctx, entry.Index, 4, []string{model.DNSAddress}); err != nil {
			return applied, nil, err
		}
		applied = append(applied, fmt.Sprintf("adapter:%d:4=%s", entry.Index, model.DNSAddress))
	}
	// Clear IPv6 resolvers so AAAA queries cannot bypass the fake-IP resolver.
	for _, entry := range ipv6 {
		if err := w.setAdapterDNS(ctx, entry.Index, 6, nil); err != nil {
			return applied, nil, err
		}
		applied = append(applied, fmt.Sprintf("adapter:%d:6=-", entry.Index))
	}
	w.flushDNS(ctx)
	return applied, nil, nil
}

func (w *winOps) restoreDNS(ctx context.Context, snapshot json.RawMessage, applied []string, _ json.RawMessage) ([]string, error) {
	var snap winSnapshot
	if err := decodeSnapshot(snapshot, &snap); err != nil {
		return nil, err
	}
	original := make(map[dnsAdapterKey]winDNSEntry, len(snap.DNS))
	for _, entry := range snap.DNS {
		key := dnsAdapterKey{index: entry.Index, family: entry.Family}
		if _, ok := original[key]; !ok {
			original[key] = entry
		}
	}
	current, err := w.dnsEntries(ctx)
	if err != nil {
		return nil, err
	}
	present := make(map[dnsAdapterKey]winDNSEntry, len(current))
	for _, entry := range current {
		key := dnsAdapterKey{index: entry.Index, family: entry.Family}
		if _, ok := present[key]; !ok {
			present[key] = entry
		}
	}
	var conflicts []string
	changed := false
	for _, record := range applied {
		key, expected, ok := parseWinDNSRecord(record)
		if !ok {
			return nil, fmt.Errorf("invalid applied DNS record %q", record)
		}
		entry, ok := present[key]
		if !ok {
			// The adapter was removed; there is nothing left to restore.
			continue
		}
		orig, ok := original[key]
		if !ok {
			conflicts = append(conflicts, fmt.Sprintf("快照中缺少适配器 %s（索引 %d）的 DNS，无法恢复", entry.Alias, key.index))
			continue
		}
		switch classifyDNSRestore(entry.Servers, expected, orig.Servers) {
		case dnsRestoreAlreadyDone:
			// A previous interrupted restore already wrote the original value.
			continue
		case dnsRestoreConflict:
			conflicts = append(conflicts, fmt.Sprintf("%s 的 IPv%d DNS 已被其他程序修改为 %v，未覆盖", entry.Alias, key.family, entry.Servers))
			continue
		}
		if err := w.setAdapterDNS(ctx, key.index, key.family, orig.Servers); err != nil {
			return conflicts, err
		}
		changed = true
	}
	if changed {
		w.flushDNS(ctx)
	}
	return conflicts, nil
}

func (w *winOps) checkDNS(ctx context.Context, applied []string, _ json.RawMessage) ([]string, error) {
	if len(applied) == 0 {
		return nil, nil
	}
	current, err := w.dnsEntries(ctx)
	if err != nil {
		return nil, err
	}
	present := make(map[dnsAdapterKey]winDNSEntry, len(current))
	for _, entry := range current {
		key := dnsAdapterKey{index: entry.Index, family: entry.Family}
		if _, ok := present[key]; !ok {
			present[key] = entry
		}
	}
	var conflicts []string
	for _, record := range applied {
		key, expected, ok := parseWinDNSRecord(record)
		if !ok {
			return nil, fmt.Errorf("invalid applied DNS record %q", record)
		}
		entry, ok := present[key]
		if !ok {
			continue
		}
		if !sameServers(entry.Servers, expected) {
			conflicts = append(conflicts, fmt.Sprintf("%s 的 IPv%d DNS 已变为 %v", entry.Alias, key.family, entry.Servers))
		}
	}
	return conflicts, nil
}

// setAdapterDNS sets or clears DNS by interface index so localized adapter
// names never need to be passed through netsh.
func (w *winOps) setAdapterDNS(ctx context.Context, index, family int, servers []string) error {
	if index <= 0 || (family != 4 && family != 6) {
		return fmt.Errorf("invalid DNS adapter index=%d family=%d", index, family)
	}
	proto := "ipv4"
	if family == 6 {
		proto = "ipv6"
	}
	name := fmt.Sprintf("name=%d", index)
	args := []string{"interface", proto, "set", "dnsservers", name, "source=static"}
	if len(servers) == 0 {
		args = append(args, "address=none")
	} else {
		args = append(args, "address="+servers[0])
		if family == 4 {
			args = append(args, "validate=no")
		}
	}
	if _, err := w.runner.Run(ctx, w.netsh, args...); err != nil {
		return fmt.Errorf("set IPv%d DNS for adapter %d: %w", family, index, err)
	}
	for i, server := range servers[1:] {
		add := []string{"interface", proto, "add", "dnsservers", name,
			"address=" + server, fmt.Sprintf("index=%d", i+2)}
		if family == 4 {
			add = append(add, "validate=no")
		}
		if _, err := w.runner.Run(ctx, w.netsh, add...); err != nil {
			return fmt.Errorf("add IPv%d DNS for adapter %d: %w", family, index, err)
		}
	}
	return nil
}

func (w *winOps) dnsEntries(ctx context.Context) ([]winDNSEntry, error) {
	out, err := w.runner.Run(ctx, w.powershell,
		"-NoProfile", "-NonInteractive", "-Command", winDNSQuery)
	if err != nil {
		return nil, fmt.Errorf("query adapter DNS: %w", err)
	}
	entries, err := parseGetDnsClientCSV(string(out))
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func (w *winOps) flushDNS(ctx context.Context) {
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	runQuiet(flushCtx, w.runner, w.ipconfig, "/flushdns")
}

func hasIPv4Adapter(entries []winDNSEntry) bool {
	for _, entry := range entries {
		if entry.Family == 4 {
			return true
		}
	}
	return false
}

func upInterfaceIndexes() map[int]bool {
	indexes := make(map[int]bool)
	ifaces, err := net.Interfaces()
	if err != nil {
		return indexes
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		indexes[iface.Index] = true
	}
	return indexes
}

// mapRouteInterfaceNames rewrites the numeric IPv4 interface column of `route
// print` to the interface alias the routing planner and TUN operations use.
func mapRouteInterfaceNames(routes []routing.ExistingRoute) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	names := make(map[string]string)
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				names[ip4.String()] = iface.Name
			}
		}
	}
	for i := range routes {
		if name, ok := names[routes[i].Iface]; ok {
			routes[i].Iface = name
		}
	}
}

func interfaceHasAddress(name string, want netip.Addr) bool {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipNet.IP)
		if ok && ip.Unmap() == want {
			return true
		}
	}
	return false
}

func waitForInterfaceAddress(ctx context.Context, name string, want netip.Addr) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		if iface, err := net.InterfaceByName(name); err == nil && iface.Flags&net.FlagUp != 0 {
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok {
					continue
				}
				ip, ok := netip.AddrFromSlice(ipNet.IP)
				if ok && ip.Unmap() == want {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("TUN interface %s did not come up with address %s", name, want)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// checkWintunDLL matches wintun's LoadLibraryEx search path: the process
// directory first, then System32.
func checkWintunDLL() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate net-helper executable: %w", err)
	}
	candidates := []string{filepath.Join(filepath.Dir(exe), "wintun.dll")}
	if root := os.Getenv("SystemRoot"); root != "" {
		candidates = append(candidates, filepath.Join(root, "System32", "wintun.dll"))
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return nil
		}
	}
	return errUnsupported("缺少官方签名的 wintun.dll，无法创建 Wintun 适配器")
}
