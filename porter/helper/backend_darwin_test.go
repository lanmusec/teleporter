//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

type fakeRunner struct {
	mu      sync.Mutex
	outputs map[string]string
	errs    map[string]error
	calls   [][]string
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{outputs: map[string]string{}, errs: map[string]error{}}
}

func (f *fakeRunner) key(name string, args []string) string {
	return name + " " + strings.Join(args, " ")
}

func (f *fakeRunner) set(name string, args []string, output string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.outputs[f.key(name, args)] = output
}

func (f *fakeRunner) setErr(name string, args []string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[f.key(name, args)] = err
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string{name}, args...))
	key := f.key(name, args)
	if err := f.errs[key]; err != nil {
		return nil, err
	}
	return []byte(f.outputs[key]), nil
}

func (f *fakeRunner) called(args ...string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := strings.Join(args, " ")
	for _, call := range f.calls {
		if strings.Join(call[1:], " ") == want {
			return true
		}
	}
	return false
}

func newTestMacBackend(runner *fakeRunner) *darwinBackend {
	return &darwinBackend{runner: runner, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func proxyOutput(enabled bool, server string, port int, auth bool) string {
	on := "No"
	if enabled {
		on = "Yes"
	}
	authValue := 0
	if auth {
		authValue = 1
	}
	return fmt.Sprintf("Enabled: %s\nServer: %s\nPort: %d\nAuthenticated Proxy Enabled: %d\n", on, server, port, authValue)
}

func setDefaultMacOutputs(r *fakeRunner, services ...string) {
	r.set(networksetupPath, []string{"-listallnetworkservices"}, "An asterisk (*) denotes that a network service is disabled.\n"+strings.Join(services, "\n")+"\n")
	for _, service := range services {
		r.set(networksetupPath, []string{"-getwebproxy", service}, proxyOutput(false, "", 0, false))
		r.set(networksetupPath, []string{"-getsecurewebproxy", service}, proxyOutput(false, "", 0, false))
		r.set(networksetupPath, []string{"-getsocksfirewallproxy", service}, proxyOutput(false, "", 0, false))
		r.set(networksetupPath, []string{"-getautoproxyurl", service}, "URL: (null)\nEnabled: No\n")
		r.set(networksetupPath, []string{"-getproxyautodiscovery", service}, "Auto Proxy Discovery: Off\n")
		r.set(networksetupPath, []string{"-getproxybypassdomains", service}, "There aren't any bypass domains set on "+service+".\n")
	}
}

func setAppliedMacOutputs(r *fakeRunner, service string, httpPort, socksPort int) {
	r.set(networksetupPath, []string{"-getwebproxy", service}, proxyOutput(true, "127.0.0.1", httpPort, false))
	r.set(networksetupPath, []string{"-getsecurewebproxy", service}, proxyOutput(true, "127.0.0.1", httpPort, false))
	r.set(networksetupPath, []string{"-getsocksfirewallproxy", service}, proxyOutput(true, "127.0.0.1", socksPort, false))
	r.set(networksetupPath, []string{"-getautoproxyurl", service}, "URL: (null)\nEnabled: No\n")
	r.set(networksetupPath, []string{"-getproxyautodiscovery", service}, "Auto Proxy Discovery: Off\n")
	r.set(networksetupPath, []string{"-getproxybypassdomains", service}, strings.Join(macBypassDomains, "\n")+"\n")
}

func TestDarwinCaptureAndApply(t *testing.T) {
	runner := newFakeRunner()
	setDefaultMacOutputs(runner, "Wi-Fi", "USB 10/100/1000 LAN")
	backend := newTestMacBackend(runner)
	ctx := context.Background()

	raw, err := backend.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var snap macSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Services) != 2 {
		t.Fatalf("services = %d", len(snap.Services))
	}
	if snap.Services["Wi-Fi"].Web.Enabled || snap.Services["Wi-Fi"].Web.Port != 0 {
		t.Fatalf("snapshot = %+v", snap.Services["Wi-Fi"].Web)
	}

	target := testTarget()
	if err := backend.Apply(ctx, target, raw); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]string{
		{"-setwebproxy", "Wi-Fi", "127.0.0.1", "1081"},
		{"-setsecurewebproxy", "Wi-Fi", "127.0.0.1", "1081"},
		{"-setsocksfirewallproxy", "Wi-Fi", "127.0.0.1", "1080"},
		{"-setwebproxystate", "Wi-Fi", "on"},
		{"-setautoproxystate", "Wi-Fi", "off"},
		{"-setproxyautodiscovery", "Wi-Fi", "off"},
	} {
		if !runner.called(want...) {
			t.Fatalf("missing call %v", want)
		}
	}
}

func TestDarwinPreflightRejectsAuthenticatedProxy(t *testing.T) {
	runner := newFakeRunner()
	setDefaultMacOutputs(runner, "Wi-Fi")
	runner.set(networksetupPath, []string{"-getwebproxy", "Wi-Fi"}, proxyOutput(true, "proxy.example", 3128, true))
	backend := newTestMacBackend(runner)
	if err := backend.Preflight(context.Background()); err == nil {
		t.Fatal("authenticated proxy accepted")
	}
}

func TestDarwinRestore(t *testing.T) {
	runner := newFakeRunner()
	setDefaultMacOutputs(runner, "Wi-Fi")
	backend := newTestMacBackend(runner)
	ctx := context.Background()
	raw, err := backend.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setAppliedMacOutputs(runner, "Wi-Fi", 1081, 1080)

	report, err := backend.Restore(ctx, testTarget(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Conflicts) != 0 {
		t.Fatalf("conflicts = %v", report.Conflicts)
	}
	for _, want := range [][]string{
		{"-setwebproxystate", "Wi-Fi", "off"},
		{"-setsecurewebproxystate", "Wi-Fi", "off"},
		{"-setsocksfirewallproxystate", "Wi-Fi", "off"},
		{"-setautoproxystate", "Wi-Fi", "off"},
		{"-setproxybypassdomains", "Wi-Fi", "Empty"},
	} {
		if !runner.called(want...) {
			t.Fatalf("missing restore call %v", want)
		}
	}
}

func TestDarwinRestoreConflict(t *testing.T) {
	runner := newFakeRunner()
	setDefaultMacOutputs(runner, "Wi-Fi")
	backend := newTestMacBackend(runner)
	ctx := context.Background()
	raw, err := backend.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setAppliedMacOutputs(runner, "Wi-Fi", 1081, 1080)
	runner.set(networksetupPath, []string{"-getwebproxy", "Wi-Fi"}, proxyOutput(true, "10.0.0.9", 3128, false))

	report, err := backend.Restore(ctx, testTarget(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Conflicts) == 0 || !strings.Contains(report.Conflicts[0], "Web Proxy") {
		t.Fatalf("conflicts = %v", report.Conflicts)
	}
	if runner.called("-setwebproxystate", "Wi-Fi", "off") {
		t.Fatal("conflicting web proxy was overwritten")
	}
}

func TestDarwinReconcileAndApplyAdded(t *testing.T) {
	runner := newFakeRunner()
	setDefaultMacOutputs(runner, "Wi-Fi", "Ethernet")
	backend := newTestMacBackend(runner)
	ctx := context.Background()
	raw, err := backend.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var snap macSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	delete(snap.Services, "Ethernet")
	oldRaw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}

	updated, added, err := backend.Reconcile(ctx, testTarget(), oldRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0] != "Ethernet" {
		t.Fatalf("added = %v", added)
	}
	if err := backend.ApplyAdded(ctx, testTarget(), updated, added); err != nil {
		t.Fatal(err)
	}
	if !runner.called("-setwebproxy", "Ethernet", "127.0.0.1", "1081") {
		t.Fatal("new service was not configured")
	}
}

func TestDarwinRestoreCommandError(t *testing.T) {
	runner := newFakeRunner()
	setDefaultMacOutputs(runner, "Wi-Fi")
	backend := newTestMacBackend(runner)
	ctx := context.Background()
	raw, err := backend.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setAppliedMacOutputs(runner, "Wi-Fi", 1081, 1080)
	runner.setErr(networksetupPath, []string{"-setwebproxystate", "Wi-Fi", "off"}, errors.New("boom"))
	if _, err := backend.Restore(ctx, testTarget(), raw); err == nil {
		t.Fatal("restore command error was ignored")
	}
}
