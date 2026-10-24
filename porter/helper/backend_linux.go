//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

const (
	gnomeProxySchema = "org.gnome.system.proxy"
	gnomeIgnoreHosts = "['localhost', '127.0.0.1', '::1', '*.local', '169.254.0.0/16']"
)

type linuxSnapshot struct {
	Mode         string `json:"mode"`
	HTTPHost     string `json:"http_host"`
	HTTPPort     string `json:"http_port"`
	HTTPSHost    string `json:"https_host"`
	HTTPSPort    string `json:"https_port"`
	SOCKSHost    string `json:"socks_host"`
	SOCKSPort    string `json:"socks_port"`
	UseSameProxy string `json:"use_same_proxy"`
	IgnoreHosts  string `json:"ignore_hosts"`
}

type linuxKey struct {
	schema string
	key    string
}

var linuxKeys = struct {
	Mode         linuxKey
	HTTPHost     linuxKey
	HTTPPort     linuxKey
	HTTPSHost    linuxKey
	HTTPSPort    linuxKey
	SOCKSHost    linuxKey
	SOCKSPort    linuxKey
	UseSameProxy linuxKey
	IgnoreHosts  linuxKey
}{
	Mode:         linuxKey{gnomeProxySchema, "mode"},
	HTTPHost:     linuxKey{"org.gnome.system.proxy.http", "host"},
	HTTPPort:     linuxKey{"org.gnome.system.proxy.http", "port"},
	HTTPSHost:    linuxKey{"org.gnome.system.proxy.https", "host"},
	HTTPSPort:    linuxKey{"org.gnome.system.proxy.https", "port"},
	SOCKSHost:    linuxKey{"org.gnome.system.proxy.socks", "host"},
	SOCKSPort:    linuxKey{"org.gnome.system.proxy.socks", "port"},
	UseSameProxy: linuxKey{gnomeProxySchema, "use-same-proxy"},
	IgnoreHosts:  linuxKey{gnomeProxySchema, "ignore-hosts"},
}

type linuxBackend struct {
	runner commandRunner
	log    *slog.Logger
}

func newBackend(log *slog.Logger) (Backend, error) {
	return &linuxBackend{runner: execRunner{}, log: log}, nil
}

func (b *linuxBackend) Name() string { return "linux" }

func (b *linuxBackend) run(ctx context.Context, args ...string) ([]byte, error) {
	return b.runner.Run(ctx, "gsettings", args...)
}

func (b *linuxBackend) get(ctx context.Context, k linuxKey) (string, error) {
	out, err := b.run(ctx, "get", k.schema, k.key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (b *linuxBackend) set(ctx context.Context, k linuxKey, value string) error {
	_, err := b.run(ctx, "set", k.schema, k.key, value)
	return err
}

func (b *linuxBackend) Preflight(ctx context.Context) error {
	desktop := strings.ToLower(strings.Join([]string{
		os.Getenv("XDG_CURRENT_DESKTOP"), os.Getenv("XDG_SESSION_DESKTOP"), os.Getenv("DESKTOP_SESSION"),
	}, ":"))
	if desktop != "" && !strings.Contains(desktop, "gnome") && !strings.Contains(desktop, "unity") &&
		!strings.Contains(desktop, "ubuntu") {
		return fmt.Errorf("system proxy currently supports GNOME only (desktop %q)", desktop)
	}
	if _, err := b.run(ctx, "list-keys", gnomeProxySchema); err != nil {
		return fmt.Errorf("GNOME proxy settings are unavailable: %w", err)
	}
	if _, err := b.get(ctx, linuxKeys.Mode); err != nil {
		return fmt.Errorf("GNOME proxy settings are unavailable: %w", err)
	}
	return nil
}

func (b *linuxBackend) Capture(ctx context.Context) (json.RawMessage, error) {
	snap := linuxSnapshot{}
	var err error
	if snap.Mode, err = b.get(ctx, linuxKeys.Mode); err != nil {
		return nil, err
	}
	if snap.HTTPHost, err = b.get(ctx, linuxKeys.HTTPHost); err != nil {
		return nil, err
	}
	if snap.HTTPPort, err = b.get(ctx, linuxKeys.HTTPPort); err != nil {
		return nil, err
	}
	if snap.HTTPSHost, err = b.get(ctx, linuxKeys.HTTPSHost); err != nil {
		return nil, err
	}
	if snap.HTTPSPort, err = b.get(ctx, linuxKeys.HTTPSPort); err != nil {
		return nil, err
	}
	if snap.SOCKSHost, err = b.get(ctx, linuxKeys.SOCKSHost); err != nil {
		return nil, err
	}
	if snap.SOCKSPort, err = b.get(ctx, linuxKeys.SOCKSPort); err != nil {
		return nil, err
	}
	if snap.UseSameProxy, err = b.get(ctx, linuxKeys.UseSameProxy); err != nil {
		return nil, err
	}
	if snap.IgnoreHosts, err = b.get(ctx, linuxKeys.IgnoreHosts); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (b *linuxBackend) Apply(ctx context.Context, target Target, snapshot json.RawMessage) error {
	ports, err := target.ports()
	if err != nil {
		return err
	}
	var snap linuxSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return fmt.Errorf("parse GNOME snapshot: %w", err)
	}
	steps := []struct {
		key   linuxKey
		value string
	}{
		{linuxKeys.HTTPHost, "127.0.0.1"},
		{linuxKeys.HTTPPort, strconv.Itoa(ports.HTTP)},
		{linuxKeys.HTTPSHost, "127.0.0.1"},
		{linuxKeys.HTTPSPort, strconv.Itoa(ports.HTTP)},
		{linuxKeys.SOCKSHost, "127.0.0.1"},
		{linuxKeys.SOCKSPort, strconv.Itoa(ports.SOCKS)},
		{linuxKeys.UseSameProxy, "false"},
		{linuxKeys.IgnoreHosts, gnomeIgnoreHosts},
		{linuxKeys.Mode, "manual"},
	}
	for _, step := range steps {
		if err := b.set(ctx, step.key, step.value); err != nil {
			return err
		}
	}
	return nil
}

func (b *linuxBackend) Restore(ctx context.Context, target Target, snapshot json.RawMessage) (RestoreReport, error) {
	ports, err := target.ports()
	if err != nil {
		return RestoreReport{}, err
	}
	var snap linuxSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return RestoreReport{}, fmt.Errorf("parse GNOME snapshot: %w", err)
	}
	report := RestoreReport{}
	checks := []struct {
		name     string
		key      linuxKey
		expected string
		original string
		isString bool
	}{
		{"HTTP host", linuxKeys.HTTPHost, "'127.0.0.1'", snap.HTTPHost, true},
		{"HTTP port", linuxKeys.HTTPPort, strconv.Itoa(ports.HTTP), snap.HTTPPort, false},
		{"HTTPS host", linuxKeys.HTTPSHost, "'127.0.0.1'", snap.HTTPSHost, true},
		{"HTTPS port", linuxKeys.HTTPSPort, strconv.Itoa(ports.HTTP), snap.HTTPSPort, false},
		{"SOCKS host", linuxKeys.SOCKSHost, "'127.0.0.1'", snap.SOCKSHost, true},
		{"SOCKS port", linuxKeys.SOCKSPort, strconv.Itoa(ports.SOCKS), snap.SOCKSPort, false},
		{"use-same-proxy", linuxKeys.UseSameProxy, "false", snap.UseSameProxy, false},
		{"ignore-hosts", linuxKeys.IgnoreHosts, gnomeIgnoreHosts, snap.IgnoreHosts, false},
		{"proxy mode", linuxKeys.Mode, "'manual'", snap.Mode, true},
	}
	for _, check := range checks {
		current, err := b.get(ctx, check.key)
		if err != nil {
			return report, err
		}
		if !sameGVariant(current, check.expected) {
			report.Conflicts = append(report.Conflicts, "GNOME "+check.name+" changed by another program")
			continue
		}
		restoreValue := check.original
		if check.isString {
			restoreValue = unquoteGVariantString(restoreValue)
		}
		if err := b.set(ctx, check.key, restoreValue); err != nil {
			return report, err
		}
	}
	return report, nil
}

func sameGVariant(a, b string) bool {
	norm := func(v string) string {
		v = strings.TrimSpace(v)
		v = strings.ReplaceAll(v, " ", "")
		v = strings.ReplaceAll(v, `"`, "'")
		return v
	}
	return norm(a) == norm(b)
}

func unquoteGVariantString(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return strings.ReplaceAll(v[1:len(v)-1], `\'`, `'`)
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return strings.ReplaceAll(v[1:len(v)-1], `\"`, `"`)
	}
	return v
}
