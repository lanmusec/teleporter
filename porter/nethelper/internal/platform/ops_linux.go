//go:build linux

package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/routing"
)

const (
	linuxResolvConf = "/etc/resolv.conf"
	linuxResolvedRC = "/run/systemd/resolve/resolv.conf"
)

type linuxSnapshot struct {
	Mode     string `json:"mode"`
	File     string `json:"file,omitempty"`
	Content  string `json:"content,omitempty"`
	ModeBits uint32 `json:"mode_bits,omitempty"`
}

type linuxDNSDetails struct {
	AppliedContent string `json:"applied_content,omitempty"`
}

type linuxOps struct {
	runner     commandRunner
	ipPath     string
	resolvectl string
	resolved   bool
}

func newOSOps() (osOps, error) {
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		for _, candidate := range []string{"/sbin/ip", "/usr/sbin/ip", "/usr/bin/ip"} {
			if _, statErr := os.Stat(candidate); statErr == nil {
				ipPath = candidate
				break
			}
		}
	}
	if ipPath == "" {
		return nil, errors.New("the iproute2 `ip` command is required")
	}
	ops := &linuxOps{runner: execRunner{}, ipPath: ipPath}
	if resolvectl, err := exec.LookPath("resolvectl"); err == nil {
		ops.resolvectl = resolvectl
		if info, err := os.Stat("/run/systemd/resolve"); err == nil && info.IsDir() {
			ops.resolved = true
		}
	}
	return ops, nil
}

func (l *linuxOps) preflight(ctx context.Context) error {
	if !isPrivileged() {
		return errPermission("network capture")
	}
	info, err := os.Stat("/dev/net/tun")
	if err != nil || info.IsDir() {
		return errUnsupported("系统没有可用的 /dev/net/tun 设备")
	}
	if !l.resolved {
		info, err := os.Lstat(linuxResolvConf)
		if err != nil {
			return errUnsupported("无法读取 /etc/resolv.conf，且 systemd-resolved 不可用")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errUnsupported("/etc/resolv.conf 由其他程序托管（符号链接），请安装并启用 systemd-resolved")
		}
	}
	_, err = l.runner.Run(ctx, l.ipPath, "-4", "route", "show")
	return err
}

func (l *linuxOps) snapshot(ctx context.Context) (any, error) {
	if l.resolved {
		return linuxSnapshot{Mode: "resolved"}, nil
	}
	info, err := os.Stat(linuxResolvConf)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", linuxResolvConf, err)
	}
	content, err := os.ReadFile(linuxResolvConf)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", linuxResolvConf, err)
	}
	return linuxSnapshot{
		Mode:     "file",
		File:     linuxResolvConf,
		Content:  string(content),
		ModeBits: uint32(info.Mode().Perm()),
	}, nil
}

func (l *linuxOps) upstreamDNS(ctx context.Context) ([]netip.AddrPort, error) {
	var servers []netip.AddrPort
	if l.resolved {
		if out, err := l.runner.Run(ctx, l.resolvectl, "dns"); err == nil {
			for _, link := range parseResolvectlDNS(string(out)) {
				for _, server := range link.Servers {
					if addr, ok := parseIPv4Server(server); ok {
						servers = append(servers, addr)
					}
				}
			}
		}
		if len(servers) == 0 {
			if content, err := os.ReadFile(linuxResolvedRC); err == nil {
				servers = append(servers, parseResolvConf(string(content))...)
			}
		}
	}
	if len(servers) == 0 {
		content, err := os.ReadFile(linuxResolvConf)
		if err == nil {
			servers = append(servers, parseResolvConf(string(content))...)
		}
	}
	servers = dedupeAddrPorts(servers)
	if len(servers) == 0 {
		return nil, errDNSConflict("无法确定系统上游 DNS；请先配置网络 DNS")
	}
	return servers, nil
}

func (l *linuxOps) existingRoutes(ctx context.Context) ([]routing.ExistingRoute, error) {
	out, err := l.runner.Run(ctx, l.ipPath, "-4", "route", "show")
	if err != nil {
		return nil, fmt.Errorf("read routing table: %w", err)
	}
	return parseIPRouteOutput(string(out)), nil
}

func (l *linuxOps) configureDevice(ctx context.Context, iface string) error {
	if _, err := l.runner.Run(ctx, l.ipPath, "addr", "add", model.TUNAddress, "dev", iface); err != nil {
		return fmt.Errorf("assign TUN address: %w", err)
	}
	if _, err := l.runner.Run(ctx, l.ipPath, "link", "set", "dev", iface, "up"); err != nil {
		return fmt.Errorf("bring TUN interface up: %w", err)
	}
	return nil
}

func (l *linuxOps) addRoute(ctx context.Context, iface string, prefix netip.Prefix) error {
	if _, err := l.runner.Run(ctx, l.ipPath, "route", "add", prefix.String(), "dev", iface); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "file exists") {
			return errRouteConflict("路由 " + prefix.String() + " 已存在")
		}
		return fmt.Errorf("add route %s: %w", prefix, err)
	}
	return nil
}

func (l *linuxOps) deleteRoute(ctx context.Context, iface string, prefix netip.Prefix) error {
	if _, err := l.runner.Run(ctx, l.ipPath, "route", "del", prefix.String(), "dev", iface); err != nil {
		return fmt.Errorf("delete route %s: %w", prefix, err)
	}
	return nil
}

func (l *linuxOps) applyDNS(ctx context.Context, snapshot any) ([]string, json.RawMessage, error) {
	var snap linuxSnapshot
	if err := decodeSnapshot(snapshot, &snap); err != nil {
		return nil, nil, err
	}
	switch snap.Mode {
	case "resolved":
		if _, err := l.runner.Run(ctx, l.resolvectl, "dns", tunName(), model.DNSAddress); err != nil {
			return nil, nil, fmt.Errorf("set systemd-resolved DNS: %w", err)
		}
		if _, err := l.runner.Run(ctx, l.resolvectl, "domain", tunName(), "~."); err != nil {
			// Undo the DNS server if routing the default domain failed.
			runQuiet(ctx, l.runner, l.resolvectl, "revert", tunName())
			return nil, nil, fmt.Errorf("route DNS domains to TUN: %w", err)
		}
		l.flushDNS(ctx)
		return []string{"resolved:" + tunName() + "=" + model.DNSAddress}, nil, nil
	case "file":
		appliedContent := rewriteResolvConf(snap.Content, model.DNSAddress)
		mode := os.FileMode(snap.ModeBits)
		if mode == 0 {
			mode = 0o644
		}
		if err := writeFileAtomic(snap.File, []byte(appliedContent), mode); err != nil {
			return nil, nil, fmt.Errorf("rewrite %s: %w", snap.File, err)
		}
		details, err := json.Marshal(linuxDNSDetails{AppliedContent: appliedContent})
		if err != nil {
			return nil, nil, err
		}
		return []string{"file:" + snap.File + "=" + model.DNSAddress}, details, nil
	default:
		return nil, nil, fmt.Errorf("unknown Linux DNS snapshot mode %q", snap.Mode)
	}
}

func (l *linuxOps) restoreDNS(ctx context.Context, snapshot json.RawMessage, applied []string, details json.RawMessage) ([]string, error) {
	var snap linuxSnapshot
	if err := decodeSnapshot(snapshot, &snap); err != nil {
		return nil, err
	}
	switch snap.Mode {
	case "resolved":
		iface := ""
		for _, record := range applied {
			name, _, ok := parseDNSRecord(strings.TrimPrefix(record, "resolved:"))
			if !ok {
				return nil, fmt.Errorf("invalid applied DNS record %q", record)
			}
			iface = name
		}
		if iface == "" {
			return nil, nil
		}
		out, err := l.runner.Run(ctx, l.resolvectl, "dns")
		if err != nil {
			return nil, fmt.Errorf("read systemd-resolved DNS: %w", err)
		}
		var current []string
		found := false
		for _, link := range parseResolvectlDNS(string(out)) {
			if link.Global || link.Name != iface {
				continue
			}
			found = true
			current = link.Servers
			break
		}
		if !found {
			return nil, nil
		}
		switch classifyDNSRestore(current, []string{model.DNSAddress}, nil) {
		case dnsRestoreAlreadyDone:
			// A previous interrupted restore already reverted the link.
			return nil, nil
		case dnsRestoreConflict:
			return []string{fmt.Sprintf("%s 的 DNS 已被其他程序修改为 %v，未覆盖", iface, current)}, nil
		}
		if _, err := l.runner.Run(ctx, l.resolvectl, "revert", iface); err != nil {
			return nil, fmt.Errorf("revert systemd-resolved link %s: %w", iface, err)
		}
		l.flushDNS(ctx)
		return nil, nil
	case "file":
		var dnsDetails linuxDNSDetails
		if len(details) > 0 {
			if err := json.Unmarshal(details, &dnsDetails); err != nil {
				return nil, fmt.Errorf("decode applied DNS details: %w", err)
			}
		}
		current, err := os.ReadFile(snap.File)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return []string{snap.File + " 已被删除，未恢复原 DNS 配置"}, nil
			}
			return nil, fmt.Errorf("read %s: %w", snap.File, err)
		}
		if dnsDetails.AppliedContent == "" {
			return []string{snap.File + " 缺少 helper 写入的内容记录，无法确认归属，未覆盖"}, nil
		}
		if string(current) != dnsDetails.AppliedContent {
			if string(current) == snap.Content {
				// A previous interrupted restore already wrote the original.
				return nil, nil
			}
			return []string{snap.File + " 已被其他程序修改，未覆盖"}, nil
		}
		mode := os.FileMode(snap.ModeBits)
		if mode == 0 {
			mode = 0o644
		}
		if err := writeFileAtomic(snap.File, []byte(snap.Content), mode); err != nil {
			return nil, fmt.Errorf("restore %s: %w", snap.File, err)
		}
		l.flushDNS(ctx)
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown Linux DNS snapshot mode %q", snap.Mode)
	}
}

func (l *linuxOps) checkDNS(ctx context.Context, applied []string, details json.RawMessage) ([]string, error) {
	if len(applied) == 0 {
		return nil, nil
	}
	record := applied[0]
	if strings.HasPrefix(record, "resolved:") {
		name, expected, ok := parseDNSRecord(strings.TrimPrefix(record, "resolved:"))
		if !ok {
			return nil, fmt.Errorf("invalid applied DNS record %q", record)
		}
		out, err := l.runner.Run(ctx, l.resolvectl, "dns")
		if err != nil {
			return nil, fmt.Errorf("read systemd-resolved DNS: %w", err)
		}
		for _, link := range parseResolvectlDNS(string(out)) {
			if link.Global || link.Name != name {
				continue
			}
			if !sameServers(link.Servers, []string{expected}) {
				return []string{fmt.Sprintf("%s 的 DNS 已变为 %v", name, link.Servers)}, nil
			}
			return nil, nil
		}
		return nil, nil
	}
	if strings.HasPrefix(record, "file:") {
		var dnsDetails linuxDNSDetails
		if len(details) > 0 {
			if err := json.Unmarshal(details, &dnsDetails); err != nil {
				return nil, err
			}
		}
		if dnsDetails.AppliedContent == "" {
			return nil, nil
		}
		current, err := os.ReadFile(linuxResolvConf)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return []string{linuxResolvConf + " 已被删除"}, nil
			}
			return nil, err
		}
		if string(current) != dnsDetails.AppliedContent {
			return []string{linuxResolvConf + " 已被其他程序修改"}, nil
		}
	}
	return nil, nil
}

func (l *linuxOps) flushDNS(ctx context.Context) {
	if l.resolvectl == "" {
		return
	}
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	runQuiet(flushCtx, l.runner, l.resolvectl, "flush-caches")
}

func parseIPv4Server(text string) (netip.AddrPort, bool) {
	addr, err := netip.ParseAddr(text)
	if err != nil || !addr.Is4() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, 53), true
}
