//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

const networksetupPath = "/usr/sbin/networksetup"

var macBypassDomains = []string{"localhost", "127.0.0.1", "::1", "*.local", "169.254/16"}

type macProxy struct {
	Enabled     bool   `json:"enabled"`
	Server      string `json:"server"`
	Port        int    `json:"port"`
	AuthEnabled bool   `json:"auth_enabled,omitempty"`
}

type macAutoProxy struct {
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
}

type macServiceSnapshot struct {
	Web           macProxy     `json:"web"`
	Secure        macProxy     `json:"secure"`
	Socks         macProxy     `json:"socks"`
	AutoProxy     macAutoProxy `json:"auto_proxy"`
	AutoDiscovery bool         `json:"auto_discovery"`
	Bypass        []string     `json:"bypass,omitempty"`
}

type macSnapshot struct {
	Services map[string]*macServiceSnapshot `json:"services"`
}

type darwinBackend struct {
	runner commandRunner
	log    *slog.Logger
}

func newBackend(log *slog.Logger) (Backend, error) {
	return &darwinBackend{runner: execRunner{}, log: log}, nil
}

func (b *darwinBackend) Name() string { return "macos" }

func (b *darwinBackend) run(ctx context.Context, args ...string) ([]byte, error) {
	return b.runner.Run(ctx, networksetupPath, args...)
}

func (b *darwinBackend) listServices(ctx context.Context) ([]string, error) {
	out, err := b.run(ctx, "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	if len(services) == 0 {
		return nil, fmt.Errorf("networksetup returned no enabled network services")
	}
	return services, nil
}

func (b *darwinBackend) Preflight(ctx context.Context) error {
	services, err := b.listServices(ctx)
	if err != nil {
		return err
	}
	for _, service := range services {
		for _, kind := range []string{"-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"} {
			proxy, err := b.getProxy(ctx, kind, service)
			if err != nil {
				return err
			}
			if proxy.AuthEnabled {
				return fmt.Errorf("network service %q has an authenticated proxy; disable it before enabling tporter system proxy", service)
			}
		}
	}
	return nil
}

func (b *darwinBackend) Capture(ctx context.Context) (json.RawMessage, error) {
	services, err := b.listServices(ctx)
	if err != nil {
		return nil, err
	}
	snap := macSnapshot{Services: make(map[string]*macServiceSnapshot, len(services))}
	for _, service := range services {
		s, err := b.captureService(ctx, service)
		if err != nil {
			return nil, err
		}
		snap.Services[service] = s
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (b *darwinBackend) captureService(ctx context.Context, service string) (*macServiceSnapshot, error) {
	web, err := b.getProxy(ctx, "-getwebproxy", service)
	if err != nil {
		return nil, err
	}
	secure, err := b.getProxy(ctx, "-getsecurewebproxy", service)
	if err != nil {
		return nil, err
	}
	socks, err := b.getProxy(ctx, "-getsocksfirewallproxy", service)
	if err != nil {
		return nil, err
	}
	autoProxy, err := b.getAutoProxyURL(ctx, service)
	if err != nil {
		return nil, err
	}
	autoDiscovery, err := b.getAutoDiscovery(ctx, service)
	if err != nil {
		return nil, err
	}
	bypass, err := b.getBypass(ctx, service)
	if err != nil {
		return nil, err
	}
	return &macServiceSnapshot{
		Web: web, Secure: secure, Socks: socks,
		AutoProxy: autoProxy, AutoDiscovery: autoDiscovery, Bypass: bypass,
	}, nil
}

func (b *darwinBackend) getProxy(ctx context.Context, command, service string) (macProxy, error) {
	out, err := b.run(ctx, command, service)
	if err != nil {
		return macProxy{}, err
	}
	values := parseKeyValues(string(out))
	enabled, err := parseOnOff(values["Enabled"])
	if err != nil {
		return macProxy{}, fmt.Errorf("%s %s: %w", command, service, err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(values["Port"]))
	if err != nil {
		return macProxy{}, fmt.Errorf("%s %s: invalid port %q", command, service, values["Port"])
	}
	return macProxy{
		Enabled:     enabled,
		Server:      strings.TrimSpace(values["Server"]),
		Port:        port,
		AuthEnabled: parseBoolish(values["Authenticated Proxy Enabled"]),
	}, nil
}

func (b *darwinBackend) getAutoProxyURL(ctx context.Context, service string) (macAutoProxy, error) {
	out, err := b.run(ctx, "-getautoproxyurl", service)
	if err != nil {
		return macAutoProxy{}, err
	}
	values := parseKeyValues(string(out))
	url := strings.TrimSpace(values["URL"])
	if url == "(null)" {
		url = ""
	}
	enabled, err := parseOnOff(values["Enabled"])
	if err != nil {
		return macAutoProxy{}, fmt.Errorf("-getautoproxyurl %s: %w", service, err)
	}
	return macAutoProxy{URL: url, Enabled: enabled}, nil
}

func (b *darwinBackend) getAutoDiscovery(ctx context.Context, service string) (bool, error) {
	out, err := b.run(ctx, "-getproxyautodiscovery", service)
	if err != nil {
		return false, err
	}
	values := parseKeyValues(string(out))
	value := values["Auto Proxy Discovery"]
	return parseOnOff(value)
}

func (b *darwinBackend) getBypass(ctx context.Context, service string) ([]string, error) {
	out, err := b.run(ctx, "-getproxybypassdomains", service)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(out))
	if strings.Contains(text, "There aren't any bypass domains") || text == "" {
		return nil, nil
	}
	var domains []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			domains = append(domains, line)
		}
	}
	return domains, nil
}

func parseKeyValues(text string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return values
}

func parseOnOff(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "yes", "on", "true":
		return true, nil
	case "0", "no", "off", "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid on/off value %q", value)
	}
}

func parseBoolish(value string) bool {
	on, _ := parseOnOff(value)
	return on
}

func decodeMacSnapshot(raw json.RawMessage) (*macSnapshot, error) {
	var snap macSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("parse macOS snapshot: %w", err)
	}
	if snap.Services == nil {
		snap.Services = map[string]*macServiceSnapshot{}
	}
	return &snap, nil
}

func (b *darwinBackend) Apply(ctx context.Context, target Target, snapshot json.RawMessage) error {
	ports, err := target.ports()
	if err != nil {
		return err
	}
	snap, err := decodeMacSnapshot(snapshot)
	if err != nil {
		return err
	}
	for service := range snap.Services {
		if err := b.applyService(ctx, service, ports); err != nil {
			return err
		}
	}
	return nil
}

func (b *darwinBackend) applyService(ctx context.Context, service string, ports targetPorts) error {
	steps := [][]string{
		{"-setautoproxystate", service, "off"},
		{"-setproxyautodiscovery", service, "off"},
		{"-setwebproxy", service, "127.0.0.1", strconv.Itoa(ports.HTTP)},
		{"-setwebproxystate", service, "on"},
		{"-setsecurewebproxy", service, "127.0.0.1", strconv.Itoa(ports.HTTP)},
		{"-setsecurewebproxystate", service, "on"},
		{"-setsocksfirewallproxy", service, "127.0.0.1", strconv.Itoa(ports.SOCKS)},
		{"-setsocksfirewallproxystate", service, "on"},
	}
	for _, args := range steps {
		if _, err := b.run(ctx, args...); err != nil {
			return err
		}
	}
	bypass := append([]string{"-setproxybypassdomains", service}, macBypassDomains...)
	if _, err := b.run(ctx, bypass...); err != nil {
		return err
	}
	return nil
}

func (b *darwinBackend) Restore(ctx context.Context, target Target, snapshot json.RawMessage) (RestoreReport, error) {
	ports, err := target.ports()
	if err != nil {
		return RestoreReport{}, err
	}
	snap, err := decodeMacSnapshot(snapshot)
	if err != nil {
		return RestoreReport{}, err
	}
	report := RestoreReport{}
	for service, svc := range snap.Services {
		web, err := b.getProxy(ctx, "-getwebproxy", service)
		if err != nil {
			return report, err
		}
		if matchesProxy(web, ports.HTTP) {
			if err := b.restoreProxy(ctx, service, "web", svc.Web); err != nil {
				return report, err
			}
		} else {
			report.Conflicts = append(report.Conflicts, fmt.Sprintf("%s: Web Proxy changed by another program", service))
		}

		secure, err := b.getProxy(ctx, "-getsecurewebproxy", service)
		if err != nil {
			return report, err
		}
		if matchesProxy(secure, ports.HTTP) {
			if err := b.restoreProxy(ctx, service, "secureweb", svc.Secure); err != nil {
				return report, err
			}
		} else {
			report.Conflicts = append(report.Conflicts, fmt.Sprintf("%s: Secure Web Proxy changed by another program", service))
		}

		socks, err := b.getProxy(ctx, "-getsocksfirewallproxy", service)
		if err != nil {
			return report, err
		}
		if matchesProxy(socks, ports.SOCKS) {
			if err := b.restoreProxy(ctx, service, "socksfirewall", svc.Socks); err != nil {
				return report, err
			}
		} else {
			report.Conflicts = append(report.Conflicts, fmt.Sprintf("%s: SOCKS Proxy changed by another program", service))
		}

		autoProxy, err := b.getAutoProxyURL(ctx, service)
		if err != nil {
			return report, err
		}
		if !autoProxy.Enabled {
			if err := b.restoreAutoProxy(ctx, service, svc.AutoProxy); err != nil {
				return report, err
			}
		} else {
			report.Conflicts = append(report.Conflicts, fmt.Sprintf("%s: Auto Proxy changed by another program", service))
		}

		autoDiscovery, err := b.getAutoDiscovery(ctx, service)
		if err != nil {
			return report, err
		}
		if !autoDiscovery {
			state := "off"
			if svc.AutoDiscovery {
				state = "on"
			}
			if _, err := b.run(ctx, "-setproxyautodiscovery", service, state); err != nil {
				return report, err
			}
		} else {
			report.Conflicts = append(report.Conflicts, fmt.Sprintf("%s: Auto Proxy Discovery changed by another program", service))
		}

		bypass, err := b.getBypass(ctx, service)
		if err != nil {
			return report, err
		}
		if equalStrings(bypass, macBypassDomains) {
			if err := b.restoreBypass(ctx, service, svc.Bypass); err != nil {
				return report, err
			}
		} else {
			report.Conflicts = append(report.Conflicts, fmt.Sprintf("%s: Proxy bypass domains changed by another program", service))
		}
	}
	return report, nil
}

func matchesProxy(proxy macProxy, port int) bool {
	return proxy.Enabled && proxy.Server == "127.0.0.1" && proxy.Port == port
}

func (b *darwinBackend) restoreProxy(ctx context.Context, service, commandPrefix string, orig macProxy) error {
	if orig.Server != "" || orig.Port != 0 {
		if _, err := b.run(ctx, "-set"+commandPrefix+"proxy", service, orig.Server, strconv.Itoa(orig.Port)); err != nil {
			return err
		}
	}
	state := "off"
	if orig.Enabled && orig.Server != "" {
		state = "on"
	}
	_, err := b.run(ctx, "-set"+commandPrefix+"proxystate", service, state)
	return err
}

func (b *darwinBackend) restoreAutoProxy(ctx context.Context, service string, orig macAutoProxy) error {
	if orig.URL != "" {
		if _, err := b.run(ctx, "-setautoproxyurl", service, orig.URL); err != nil {
			return err
		}
	}
	state := "off"
	if orig.Enabled {
		state = "on"
	}
	_, err := b.run(ctx, "-setautoproxystate", service, state)
	return err
}

func (b *darwinBackend) restoreBypass(ctx context.Context, service string, domains []string) error {
	if len(domains) == 0 {
		// networksetup 清空 bypass 列表的约定值是 Empty。
		_, err := b.run(ctx, "-setproxybypassdomains", service, "Empty")
		return err
	}
	args := append([]string{"-setproxybypassdomains", service}, domains...)
	_, err := b.run(ctx, args...)
	return err
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (b *darwinBackend) Reconcile(ctx context.Context, target Target, snapshot json.RawMessage) (json.RawMessage, []string, error) {
	snap, err := decodeMacSnapshot(snapshot)
	if err != nil {
		return nil, nil, err
	}
	services, err := b.listServices(ctx)
	if err != nil {
		return nil, nil, err
	}
	var added []string
	for _, service := range services {
		if _, ok := snap.Services[service]; ok {
			continue
		}
		svc, err := b.captureService(ctx, service)
		if err != nil {
			return nil, nil, err
		}
		snap.Services[service] = svc
		added = append(added, service)
	}
	if len(added) == 0 {
		return snapshot, nil, nil
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, nil, err
	}
	return raw, added, nil
}

func (b *darwinBackend) ApplyAdded(ctx context.Context, target Target, snapshot json.RawMessage, added []string) error {
	ports, err := target.ports()
	if err != nil {
		return err
	}
	snap, err := decodeMacSnapshot(snapshot)
	if err != nil {
		return err
	}
	for _, service := range added {
		if _, ok := snap.Services[service]; !ok {
			continue
		}
		if err := b.applyService(ctx, service, ports); err != nil {
			return err
		}
	}
	return nil
}
