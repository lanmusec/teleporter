//go:build darwin

package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/routing"
)

const (
	darwinIfconfig     = "/sbin/ifconfig"
	darwinRoute        = "/sbin/route"
	darwinNetstat      = "/usr/sbin/netstat"
	darwinNetworksetup = "/usr/sbin/networksetup"
	darwinScutil       = "/usr/sbin/scutil"
	darwinFlushCache   = "/usr/bin/dscacheutil"
	darwinKillall      = "/usr/bin/killall"
)

type darwinDNSService struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"`
}

type darwinSnapshot struct {
	DNS []darwinDNSService `json:"dns"`
}

type darwinOps struct {
	runner commandRunner
}

func newOSOps() (osOps, error) {
	for _, path := range []string{darwinIfconfig, darwinRoute, darwinNetstat, darwinNetworksetup, darwinScutil} {
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("required macOS network tool %s is unavailable: %w", path, err)
		}
	}
	return &darwinOps{runner: execRunner{}}, nil
}

func (d *darwinOps) preflight(ctx context.Context) error {
	if !isPrivileged() {
		return errPermission("network capture")
	}
	if _, err := d.runner.Run(ctx, darwinNetworksetup, "-listallnetworkservices"); err != nil {
		return fmt.Errorf("query network services: %w", err)
	}
	return nil
}

func (d *darwinOps) snapshot(ctx context.Context) (any, error) {
	services, err := d.networkServices(ctx)
	if err != nil {
		return nil, err
	}
	if len(services) == 0 {
		return nil, errUnsupported("没有启用的网络服务，无法设置系统 DNS")
	}
	snap := darwinSnapshot{DNS: make([]darwinDNSService, 0, len(services))}
	for _, service := range services {
		servers, err := d.dnsServers(ctx, service)
		if err != nil {
			return nil, err
		}
		snap.DNS = append(snap.DNS, darwinDNSService{Name: service, Servers: servers})
	}
	return snap, nil
}

func (d *darwinOps) upstreamDNS(ctx context.Context) ([]netip.AddrPort, error) {
	out, err := d.runner.Run(ctx, darwinScutil, "--dns")
	if err != nil {
		return nil, fmt.Errorf("read system DNS: %w", err)
	}
	servers := parseScutilDNS(string(out))
	servers = dedupeAddrPorts(servers)
	if len(servers) == 0 {
		return nil, errDNSConflict("无法确定系统上游 DNS；请先连接网络")
	}
	return servers, nil
}

func (d *darwinOps) existingRoutes(ctx context.Context) ([]routing.ExistingRoute, error) {
	out, err := d.runner.Run(ctx, darwinNetstat, "-rn", "-f", "inet")
	if err != nil {
		return nil, fmt.Errorf("read routing table: %w", err)
	}
	return parseNetstatRoutes(string(out)), nil
}

func (d *darwinOps) configureDevice(ctx context.Context, iface string) error {
	if _, err := d.runner.Run(ctx, darwinIfconfig, iface, "inet",
		model.TUNPrefix.Addr().String(), model.TUNPrefix.Addr().String(),
		"netmask", "255.255.0.0", "up"); err != nil {
		return fmt.Errorf("configure TUN interface %s: %w", iface, err)
	}
	// utun 是点对点接口：上面的 ifconfig 只为本地地址生成 /32 主机路由，
	// 不会生成 198.18.0.0/16 的网段路由。缺了它，DNS/fake-IP 地址不可达
	// （查询会走默认网关超时），这里显式补上。
	if err := d.ensureFakePoolRoute(ctx, iface); err != nil {
		return err
	}
	return nil
}

func (d *darwinOps) ensureFakePoolRoute(ctx context.Context, iface string) error {
	existing, err := d.existingRoutes(ctx)
	if err != nil {
		return fmt.Errorf("read routing table: %w", err)
	}
	for _, route := range existing {
		if route.Prefix.Masked() != model.FakePool {
			continue
		}
		if route.Iface == iface {
			return nil
		}
		return errRouteConflict(fmt.Sprintf("fake-IP 网段 %s 已被接口 %s 接管", model.FakePool, route.Iface))
	}
	if _, err := d.runner.Run(ctx, darwinRoute, "-n", "add", "-net", model.FakePool.String(), "-interface", iface); err != nil {
		return fmt.Errorf("add fake-IP route %s: %w", model.FakePool, err)
	}
	return nil
}

func (d *darwinOps) addRoute(ctx context.Context, iface string, prefix netip.Prefix) error {
	if _, err := d.runner.Run(ctx, darwinRoute, "-n", "add", "-net", prefix.String(), "-interface", iface); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "file exists") {
			return errRouteConflict("路由 " + prefix.String() + " 已存在")
		}
		return fmt.Errorf("add route %s: %w", prefix, err)
	}
	return nil
}

func (d *darwinOps) deleteRoute(ctx context.Context, iface string, prefix netip.Prefix) error {
	if _, err := d.runner.Run(ctx, darwinRoute, "-n", "delete", "-net", prefix.String(), "-interface", iface); err != nil {
		return fmt.Errorf("delete route %s: %w", prefix, err)
	}
	return nil
}

func (d *darwinOps) applyDNS(ctx context.Context, snapshot any) ([]string, json.RawMessage, error) {
	var snap darwinSnapshot
	if err := decodeSnapshot(snapshot, &snap); err != nil {
		return nil, nil, err
	}
	var applied []string
	for _, service := range snap.DNS {
		if _, err := d.runner.Run(ctx, darwinNetworksetup, "-setdnsservers", service.Name, model.DNSAddress); err != nil {
			return applied, nil, fmt.Errorf("set DNS for %s: %w", service.Name, err)
		}
		applied = append(applied, service.Name+"="+model.DNSAddress)
	}
	d.flushDNS(ctx)
	return applied, nil, nil
}

func (d *darwinOps) restoreDNS(ctx context.Context, snapshot json.RawMessage, applied []string, _ json.RawMessage) ([]string, error) {
	var snap darwinSnapshot
	if err := decodeSnapshot(snapshot, &snap); err != nil {
		return nil, err
	}
	original := make(map[string][]string, len(snap.DNS))
	for _, service := range snap.DNS {
		original[service.Name] = service.Servers
	}
	currentServices, err := d.networkServices(ctx)
	if err != nil {
		return nil, err
	}
	present := make(map[string]struct{}, len(currentServices))
	for _, service := range currentServices {
		present[service] = struct{}{}
	}
	var conflicts []string
	changed := false
	for _, record := range applied {
		name, expected, ok := parseDNSRecord(record)
		if !ok {
			return nil, fmt.Errorf("invalid applied DNS record %q", record)
		}
		if _, ok := present[name]; !ok {
			// The network service was removed; there is nothing left to restore.
			continue
		}
		current, err := d.dnsServers(ctx, name)
		if err != nil {
			return conflicts, err
		}
		servers, ok := original[name]
		if !ok {
			conflicts = append(conflicts, fmt.Sprintf("快照中缺少网络服务 %s，无法恢复 DNS", name))
			continue
		}
		switch classifyDNSRestore(current, []string{expected}, servers) {
		case dnsRestoreAlreadyDone:
			// A previous interrupted restore already wrote the original value.
			continue
		case dnsRestoreConflict:
			conflicts = append(conflicts, fmt.Sprintf("%s 的 DNS 已被其他程序修改为 %v，未覆盖", name, current))
			continue
		}
		args := []string{"-setdnsservers", name}
		if len(servers) == 0 {
			args = append(args, "Empty")
		} else {
			args = append(args, servers...)
		}
		if _, err := d.runner.Run(ctx, darwinNetworksetup, args...); err != nil {
			return conflicts, fmt.Errorf("restore DNS for %s: %w", name, err)
		}
		changed = true
	}
	if changed {
		d.flushDNS(ctx)
	}
	return conflicts, nil
}

func (d *darwinOps) checkDNS(ctx context.Context, applied []string, _ json.RawMessage) ([]string, error) {
	if len(applied) == 0 {
		return nil, nil
	}
	currentServices, err := d.networkServices(ctx)
	if err != nil {
		return nil, err
	}
	present := make(map[string]struct{}, len(currentServices))
	for _, service := range currentServices {
		present[service] = struct{}{}
	}
	var conflicts []string
	for _, record := range applied {
		name, expected, ok := parseDNSRecord(record)
		if !ok {
			return nil, fmt.Errorf("invalid applied DNS record %q", record)
		}
		if _, ok := present[name]; !ok {
			continue
		}
		current, err := d.dnsServers(ctx, name)
		if err != nil {
			return nil, err
		}
		if !sameServers(current, []string{expected}) {
			conflicts = append(conflicts, fmt.Sprintf("%s 的 DNS 已变为 %v", name, current))
		}
	}
	return conflicts, nil
}

func (d *darwinOps) networkServices(ctx context.Context) ([]string, error) {
	out, err := d.runner.Run(ctx, darwinNetworksetup, "-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("list network services: %w", err)
	}
	return parseNetworkServiceList(string(out)), nil
}

func (d *darwinOps) dnsServers(ctx context.Context, service string) ([]string, error) {
	out, err := d.runner.Run(ctx, darwinNetworksetup, "-getdnsservers", service)
	if err != nil {
		return nil, fmt.Errorf("read DNS for %s: %w", service, err)
	}
	return parseNetworksetupDNS(string(out)), nil
}

func (d *darwinOps) flushDNS(ctx context.Context) {
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	runQuiet(flushCtx, d.runner, darwinFlushCache, "-flushcache")
	runQuiet(flushCtx, d.runner, darwinKillall, "-HUP", "mDNSResponder")
}
