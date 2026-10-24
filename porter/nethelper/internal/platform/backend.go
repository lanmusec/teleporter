// Package platform owns the privileged OS integration of the TUN helper: TUN
// device creation, split routes, OS DNS snapshot/apply/restore, IPC endpoint,
// peer identity, installation, and lifecycle locking. Platform backends are
// selected at build time; the shared backend enforces the restore and conflict
// semantics required by the control layer.
package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/control"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/datapath"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
	"github.com/lanmusec/teleporter/porter/nethelper/internal/routing"
)

const cleanupTimeout = 20 * time.Second

// osOps is the platform-specific half of the backend. Implementations use
// fixed-argument commands or syscalls and never overwrite network settings
// they do not own.
type osOps interface {
	preflight(ctx context.Context) error
	snapshot(ctx context.Context) (any, error)
	upstreamDNS(ctx context.Context) ([]netip.AddrPort, error)
	existingRoutes(ctx context.Context) ([]routing.ExistingRoute, error)
	configureDevice(ctx context.Context, iface string) error
	addRoute(ctx context.Context, iface string, prefix netip.Prefix) error
	deleteRoute(ctx context.Context, iface string, prefix netip.Prefix) error
	applyDNS(ctx context.Context, snapshot any) ([]string, json.RawMessage, error)
	restoreDNS(ctx context.Context, snapshot json.RawMessage, applied []string, details json.RawMessage) ([]string, error)
	checkDNS(ctx context.Context, applied []string, details json.RawMessage) ([]string, error)
}

// Backend implements control.Backend. A single helper process serializes all
// operations through control, so the backend mutex only protects stats checks
// and rollback paths.
type Backend struct {
	log *slog.Logger
	ops osOps

	mu       sync.Mutex
	snapshot json.RawMessage
	upstream []netip.AddrPort
	iface    string
	tunnel   *datapath.Tunnel
}

func NewBackend(logger *slog.Logger) (*Backend, error) {
	if logger == nil {
		logger = slog.Default()
	}
	ops, err := newOSOps()
	if err != nil {
		return nil, err
	}
	return &Backend{log: logger, ops: ops}, nil
}

func (b *Backend) Preflight(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ops.preflight(ctx)
}

func (b *Backend) Snapshot(ctx context.Context, cfg *model.Normalized) (json.RawMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tunnel != nil {
		return nil, errors.New("TUN capture is already active; restore it before taking a new snapshot")
	}
	snap, err := b.ops.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("encode net-helper snapshot: %w", err)
	}
	b.snapshot = raw
	return raw, nil
}

func (b *Backend) Apply(ctx context.Context, cfg *model.Normalized, previous *control.AppliedState) (*control.AppliedState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if previous == nil {
		return b.freshApplyLocked(ctx, cfg)
	}
	return b.updateLocked(ctx, cfg, previous)
}

func (b *Backend) freshApplyLocked(ctx context.Context, cfg *model.Normalized) (*control.AppliedState, error) {
	if len(b.snapshot) == 0 {
		return nil, errors.New("net-helper snapshot is missing")
	}
	if b.tunnel != nil {
		return nil, errors.New("TUN capture is already active")
	}
	upstream, err := b.ops.upstreamDNS(ctx)
	if err != nil {
		return nil, err
	}
	upstream, err = normalizeUpstream(upstream)
	if err != nil {
		return nil, err
	}
	dev, err := createDevice()
	if err != nil {
		return nil, fmt.Errorf("create TUN device: %w", err)
	}
	iface, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("read TUN interface name: %w", err)
	}
	if err := b.ops.configureDevice(ctx, iface); err != nil {
		_ = dev.Close()
		return nil, err
	}
	tunnel, err := datapath.Start(dev, datapath.Config{
		SocksAddr:   cfg.SocksAddr,
		Egress:      cfg.Egress,
		UDPEnabled:  cfg.Config.UDPEnabled,
		DNSFallback: cfg.Config.DNSFallback,
		DNSSuffixes: cfg.DNSSuffixes,
		UpstreamDNS: upstream,
		Logger:      b.log,
	})
	if err != nil {
		return nil, fmt.Errorf("start TUN datapath: %w", err)
	}
	b.tunnel = tunnel
	b.iface = iface
	b.upstream = append([]netip.AddrPort(nil), upstream...)

	plan, err := b.planRoutes(ctx, cfg, iface)
	if err != nil {
		closeErr := b.closeTunnelLocked()
		if closeErr != nil {
			return &control.AppliedState{Interface: iface}, fmt.Errorf("%w (close TUN: %v)", err, closeErr)
		}
		return nil, err
	}
	var added []netip.Prefix
	for _, prefix := range plan.Add {
		if err := b.ops.addRoute(ctx, iface, prefix); err != nil {
			cleanupErr := b.cleanupRoutes(ctx, iface, added)
			closeErr := b.closeTunnelLocked()
			if cleanupErr != nil || closeErr != nil {
				return partialApplied(iface, added, nil, nil, plan), fmt.Errorf("%w (rollback: %v %v)", err, cleanupErr, closeErr)
			}
			return nil, err
		}
		added = append(added, prefix)
	}
	owned := append(append([]netip.Prefix(nil), plan.Add...), plan.Present...)

	appliedDNS, dnsDetails, err := b.ops.applyDNS(ctx, b.pendingSnapshot())
	if err != nil {
		// Roll back everything we may have installed. A failed rollback is
		// returned as a partial state so the journal records a conflict.
		cleanupCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		conflicts, dnsErr := b.ops.restoreDNS(cleanupCtx, b.pendingSnapshot(), appliedDNS, dnsDetails)
		routeErr := b.cleanupRoutes(cleanupCtx, iface, added)
		closeErr := b.closeTunnelLocked()
		if dnsErr != nil || len(conflicts) > 0 || routeErr != nil || closeErr != nil {
			partial := partialApplied(iface, owned, appliedDNS, dnsDetails, plan)
			var errs []error
			if dnsErr != nil {
				errs = append(errs, fmt.Errorf("restore DNS: %w", dnsErr))
			}
			if len(conflicts) > 0 {
				errs = append(errs, fmt.Errorf("restore DNS conflicts: %v", conflicts))
			}
			if routeErr != nil {
				errs = append(errs, fmt.Errorf("remove routes: %w", routeErr))
			}
			if closeErr != nil {
				errs = append(errs, fmt.Errorf("close TUN: %w", closeErr))
			}
			return partial, fmt.Errorf("apply TUN DNS failed: %w (rollback incomplete: %v)", err, errors.Join(errs...))
		}
		return nil, fmt.Errorf("apply TUN DNS: %w", err)
	}

	applied := &control.AppliedState{
		Interface: iface,
		Routes:    prefixesToStrings(owned),
		DNS:       appliedDNS,
		Details:   dnsDetails,
		Warnings:  append(planWarnings(plan), tunnelWarnings(tunnel)...),
	}
	b.log.Info("TUN backend applied", "interface", iface, "routes", len(owned), "dns", len(appliedDNS))
	return applied, nil
}

func (b *Backend) updateLocked(ctx context.Context, cfg *model.Normalized, previous *control.AppliedState) (*control.AppliedState, error) {
	if b.tunnel == nil || b.iface == "" {
		return nil, errors.New("no active TUN capture to update")
	}
	plan, err := b.planRoutes(ctx, cfg, b.iface)
	if err != nil {
		return nil, err
	}
	var added []netip.Prefix
	for _, prefix := range plan.Add {
		if err := b.ops.addRoute(ctx, b.iface, prefix); err != nil {
			cleanupErr := b.cleanupRoutes(ctx, b.iface, added)
			if cleanupErr != nil {
				return partialApplied(b.iface, append(previousRoutePrefixes(previous), added...), previous.DNS, previous.Details, plan), fmt.Errorf("%w (rollback: %v)", err, cleanupErr)
			}
			return nil, err
		}
		added = append(added, prefix)
	}
	if err := b.tunnel.Update(datapath.Config{
		SocksAddr:   cfg.SocksAddr,
		Egress:      cfg.Egress,
		UDPEnabled:  cfg.Config.UDPEnabled,
		DNSFallback: cfg.Config.DNSFallback,
		DNSSuffixes: cfg.DNSSuffixes,
		UpstreamDNS: append([]netip.AddrPort(nil), b.upstream...),
		Logger:      b.log,
	}); err != nil {
		cleanupErr := b.cleanupRoutes(ctx, b.iface, added)
		if cleanupErr != nil {
			return partialApplied(b.iface, append(previousRoutePrefixes(previous), added...), previous.DNS, previous.Details, plan), fmt.Errorf("update TUN policy: %w (rollback: %v)", err, cleanupErr)
		}
		return nil, fmt.Errorf("update TUN policy: %w", err)
	}
	desired := append(append([]netip.Prefix(nil), plan.Add...), plan.Present...)
	old := routing.Difference(previousRoutePrefixes(previous), desired)
	remaining := append([]netip.Prefix(nil), desired...)
	for _, prefix := range old {
		if err := b.ops.deleteRoute(ctx, b.iface, prefix); err != nil {
			// Keep the removed route in the applied state only when it may still
			// exist; restore tolerates already-removed routes.
			remaining = append(remaining, prefix)
			return partialApplied(b.iface, remaining, previous.DNS, previous.Details, plan), fmt.Errorf("remove obsolete TUN route: %w", err)
		}
	}
	applied := &control.AppliedState{
		Interface: b.iface,
		Routes:    prefixesToStrings(desired),
		DNS:       append([]string(nil), previous.DNS...),
		Details:   append(json.RawMessage(nil), previous.Details...),
		Warnings:  append(planWarnings(plan), tunnelWarnings(b.tunnel)...),
	}
	b.log.Info("TUN backend updated", "interface", b.iface, "routes", len(desired))
	return applied, nil
}

func (b *Backend) Restore(ctx context.Context, cfg model.Config, snapshot json.RawMessage, applied *control.AppliedState) (control.RestoreResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var result control.RestoreResult
	if applied == nil {
		b.resetLocked()
		return result, nil
	}
	if len(snapshot) == 0 {
		return result, errors.New("net-helper snapshot is missing; refusing to guess previous DNS settings")
	}
	if len(applied.DNS) > 0 {
		conflicts, err := b.ops.restoreDNS(ctx, snapshot, applied.DNS, applied.Details)
		result.Conflicts = append(result.Conflicts, conflicts...)
		if err != nil {
			return result, fmt.Errorf("restore DNS: %w", err)
		}
	}
	iface := applied.Interface
	if iface == "" {
		iface = b.iface
	}
	if iface != "" {
		owned := stringsToPrefixes(applied.Routes)
		conflicts, err := b.removeOwnedRoutes(ctx, iface, owned)
		result.Conflicts = append(result.Conflicts, conflicts...)
		if err != nil {
			return result, err
		}
	}
	if err := b.closeTunnelLocked(); err != nil {
		return result, fmt.Errorf("close TUN device: %w", err)
	}
	b.resetLocked()
	b.log.Info("TUN backend restored")
	return result, nil
}

// removeOwnedRoutes deletes only routes that still point at our TUN. Missing
// routes are fine (the interface may already be gone); routes that now point
// elsewhere are reported as conflicts and never overwritten.
func (b *Backend) removeOwnedRoutes(ctx context.Context, iface string, owned []netip.Prefix) ([]string, error) {
	if len(owned) == 0 {
		return nil, nil
	}
	current, err := b.ops.existingRoutes(ctx)
	if err != nil {
		return nil, fmt.Errorf("read current routes: %w", err)
	}
	byPrefix := make(map[netip.Prefix][]routing.ExistingRoute)
	for _, route := range current {
		byPrefix[route.Prefix] = append(byPrefix[route.Prefix], route)
	}
	var conflicts []string
	var errs []error
	for _, prefix := range owned {
		matches := byPrefix[prefix]
		if len(matches) == 0 {
			continue
		}
		ours := false
		foreign := ""
		for _, route := range matches {
			if route.Iface == iface {
				ours = true
			} else if foreign == "" {
				foreign = route.Iface
			}
		}
		if !ours {
			conflicts = append(conflicts, fmt.Sprintf("路由 %s 已被其他接口 %s 接管，未修改", prefix, foreign))
			continue
		}
		if err := b.ops.deleteRoute(ctx, iface, prefix); err != nil {
			errs = append(errs, err)
		}
	}
	return conflicts, errors.Join(errs...)
}

func (b *Backend) Check(ctx context.Context, cfg *model.Normalized, applied *control.AppliedState) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if applied == nil {
		return nil, nil
	}
	var conflicts []string
	if len(applied.DNS) > 0 {
		dnsConflicts, err := b.ops.checkDNS(ctx, applied.DNS, applied.Details)
		if err != nil {
			return nil, fmt.Errorf("check DNS: %w", err)
		}
		conflicts = append(conflicts, dnsConflicts...)
	}
	if applied.Interface != "" && len(applied.Routes) > 0 {
		current, err := b.ops.existingRoutes(ctx)
		if err != nil {
			return nil, fmt.Errorf("check routes: %w", err)
		}
		byPrefix := make(map[netip.Prefix][]routing.ExistingRoute)
		for _, route := range current {
			byPrefix[route.Prefix] = append(byPrefix[route.Prefix], route)
		}
		for _, prefix := range stringsToPrefixes(applied.Routes) {
			matches := byPrefix[prefix]
			if len(matches) == 0 {
				conflicts = append(conflicts, fmt.Sprintf("路由 %s 已被外部移除", prefix))
				continue
			}
			found := false
			for _, route := range matches {
				if route.Iface == applied.Interface {
					found = true
					break
				}
			}
			if !found {
				conflicts = append(conflicts, fmt.Sprintf("路由 %s 已指向其他接口 %s", prefix, matches[0].Iface))
			}
		}
	}
	return conflicts, nil
}

// Stats implements control.StatsProvider.
func (b *Backend) Stats() any {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tunnel == nil {
		return nil
	}
	return b.tunnel.Stats()
}

func (b *Backend) planRoutes(ctx context.Context, cfg *model.Normalized, iface string) (*routing.Plan, error) {
	local, err := localIPv4Prefixes(iface)
	if err != nil {
		return nil, fmt.Errorf("list local interfaces: %w", err)
	}
	existing, err := b.ops.existingRoutes(ctx)
	if err != nil {
		return nil, fmt.Errorf("list existing routes: %w", err)
	}
	return routing.Build(routing.Input{
		Egress:   cfg.Egress,
		Local:    local,
		Existing: existing,
		TunName:  iface,
	})
}

func (b *Backend) cleanupRoutes(ctx context.Context, iface string, prefixes []netip.Prefix) error {
	var errs []error
	for _, prefix := range prefixes {
		if err := b.ops.deleteRoute(ctx, iface, prefix); err != nil {
			// A route that is already gone is not an error.
			if isMissingRoute(err) {
				continue
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (b *Backend) closeTunnelLocked() error {
	if b.tunnel == nil {
		b.iface = ""
		return nil
	}
	err := b.tunnel.Close()
	b.tunnel = nil
	b.iface = ""
	return err
}

func (b *Backend) resetLocked() {
	b.iface = ""
	b.tunnel = nil
	b.snapshot = nil
	b.upstream = nil
}

func (b *Backend) pendingSnapshot() json.RawMessage {
	return append(json.RawMessage(nil), b.snapshot...)
}

func partialApplied(iface string, routes []netip.Prefix, dns []string, details json.RawMessage, plan *routing.Plan) *control.AppliedState {
	return &control.AppliedState{
		Interface: iface,
		Routes:    prefixesToStrings(routes),
		DNS:       append([]string(nil), dns...),
		Details:   append(json.RawMessage(nil), details...),
		Warnings:  planWarnings(plan),
	}
}

func previousRoutePrefixes(applied *control.AppliedState) []netip.Prefix {
	if applied == nil {
		return nil
	}
	return stringsToPrefixes(applied.Routes)
}

func planWarnings(plan *routing.Plan) []control.Warning {
	if plan == nil {
		return nil
	}
	out := make([]control.Warning, 0, len(plan.Warnings))
	for _, warning := range plan.Warnings {
		out = append(out, control.Warning{Code: warning.Code, Detail: warning.Detail})
	}
	return out
}

func tunnelWarnings(tunnel *datapath.Tunnel) []control.Warning {
	if tunnel == nil {
		return nil
	}
	warnings := tunnel.Warnings()
	out := make([]control.Warning, 0, len(warnings))
	for _, warning := range warnings {
		out = append(out, control.Warning{Code: warning.Code, Detail: warning.Detail})
	}
	return out
}

func normalizeUpstream(in []netip.AddrPort) ([]netip.AddrPort, error) {
	seen := make(map[netip.AddrPort]struct{}, len(in))
	out := make([]netip.AddrPort, 0, len(in))
	for _, addr := range in {
		if !addr.IsValid() || !addr.Addr().Is4() || addr.Addr().IsLoopback() ||
			addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() ||
			model.FakePool.Contains(addr.Addr()) {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
		if len(out) == 16 {
			break
		}
	}
	if len(out) == 0 {
		return nil, &model.Error{Code: "dns_conflict", Message: "无法从系统解析器确定可用的上游 DNS（仅发现回环或缺失地址）"}
	}
	return out, nil
}

// createDevice creates the platform TUN. The device name is a fixed local
// choice and never derived from client input.
func createDevice() (tun.Device, error) {
	return tun.CreateTUN(tunName(), model.MTU)
}

// isMissingRoute recognizes the common "route already gone" errors produced by
// the platform delete commands, so cleanup does not report a false conflict.
func isMissingRoute(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"not in table",
		"no such process",
		"no such file",
		"cannot find",
		"not found",
		"does not exist",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}
