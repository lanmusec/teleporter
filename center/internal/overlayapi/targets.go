package overlayapi

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlayacl"
)

const (
	maxNetworkTargets = 1024
	maxTargetNameLen  = 64
)

// ErrTargetMappingUnavailable means a target cannot be mapped because no
// gateway real prefix currently covers it.
var ErrTargetMappingUnavailable = errors.New("overlayapi: target is not covered by a registered gateway prefix")

// TargetPermission is one allowed L4 service for a target.
type TargetPermission struct {
	Protocol string `json:"protocol,omitempty"`
	Ports    string `json:"ports,omitempty"`
}

// TargetSpec is the administrator input for one real /32 -> virtual /32
// target. Allowed users are expanded to their currently joined devices by the
// center when generating gateway ACL rules.
type TargetSpec struct {
	Name           string             `json:"name"`
	RealPrefix     string             `json:"real_prefix"`
	AllowedUserIDs []uint64           `json:"allowed_user_ids"`
	Permissions    []TargetPermission `json:"permissions"`
	Enabled        bool               `json:"enabled"`
}

// TargetView is the read model returned to the management API.
type TargetView struct {
	ID             uint64             `json:"id"`
	Name           string             `json:"name"`
	RealPrefix     string             `json:"real_prefix"`
	VirtualPrefix  string             `json:"virtual_prefix,omitempty"`
	AllowedUserIDs []uint64           `json:"allowed_user_ids"`
	Permissions    []TargetPermission `json:"permissions"`
	Enabled        bool               `json:"enabled"`
}

type target struct {
	id           uint64
	name         string
	networkUID   uint64
	realAddr     netip.Addr
	allowedUsers []uint64
	permissions  []TargetPermission
	enabled      bool
}

type normalizedTarget struct {
	name         string
	realAddr     netip.Addr
	allowedUsers []uint64
	permissions  []TargetPermission
	enabled      bool
}

// ListNetworkTargets returns a copy of one network's targets. Virtual
// addresses are derived from the current gateway mappings; they are empty when
// no mapping is currently available.
func (c *Controller) ListNetworkTargets(networkUID uint64) ([]TargetView, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	targets := append([]*target(nil), c.targets[networkUID]...)
	sort.Slice(targets, func(i, j int) bool { return targets[i].id < targets[j].id })
	out := make([]TargetView, 0, len(targets))
	for _, t := range targets {
		virtual := ""
		if addr, ok := c.targetVirtualAddrLocked(networkUID, t.realAddr); ok {
			virtual = netip.PrefixFrom(addr, 32).String()
		}
		out = append(out, targetView(t, virtual))
	}
	return out, c.revision
}

// ReplaceNetworkTargets atomically replaces all targets of one network. Each
// enabled target must be a /32 covered by a currently registered gateway real
// prefix. Rule IDs are assigned by the center.
func (c *Controller) ReplaceNetworkTargets(networkUID uint64, specs []TargetSpec) ([]TargetView, uint64, error) {
	if networkUID == 0 {
		return nil, 0, errors.New("network_uid is required")
	}
	if len(specs) > maxNetworkTargets {
		return nil, 0, fmt.Errorf("too many targets (%d > %d)", len(specs), maxNetworkTargets)
	}
	normalized := make([]normalizedTarget, 0, len(specs))
	seen := make(map[netip.Addr]struct{}, len(specs))
	for i, spec := range specs {
		nt, err := normalizeTarget(spec)
		if err != nil {
			return nil, 0, fmt.Errorf("target %d: %w", i+1, err)
		}
		if _, ok := seen[nt.realAddr]; ok {
			return nil, 0, fmt.Errorf("target %d: duplicate real address %s", i+1, nt.realAddr)
		}
		seen[nt.realAddr] = struct{}{}
		normalized = append(normalized, nt)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	for i, nt := range normalized {
		if _, ok := c.targetVirtualAddrLocked(networkUID, nt.realAddr); !ok {
			return nil, 0, fmt.Errorf("%w (target %d: %s)", ErrTargetMappingUnavailable, i+1, nt.realAddr)
		}
	}

	nextID := c.nextTargetID
	if nextID == 0 {
		nextID = 1
	}
	replacement := make([]*target, 0, len(normalized))
	for _, nt := range normalized {
		replacement = append(replacement, &target{
			id:           nextID,
			name:         nt.name,
			networkUID:   networkUID,
			realAddr:     nt.realAddr,
			allowedUsers: slices.Clone(nt.allowedUsers),
			permissions:  cloneTargetPermissions(nt.permissions),
			enabled:      nt.enabled,
		})
		nextID++
	}
	c.nextTargetID = nextID
	c.targets[networkUID] = replacement
	c.revision++
	c.notifyRevisionLocked()

	out := make([]TargetView, 0, len(replacement))
	for _, t := range replacement {
		virtual := ""
		if addr, ok := c.targetVirtualAddrLocked(networkUID, t.realAddr); ok {
			virtual = netip.PrefixFrom(addr, 32).String()
		}
		out = append(out, targetView(t, virtual))
	}
	return out, c.revision, nil
}

func normalizeTarget(spec TargetSpec) (normalizedTarget, error) {
	name, err := normalizeTargetName(spec.Name)
	if err != nil {
		return normalizedTarget{}, err
	}
	prefix, err := overlayacl.ParseIPv4Prefix(spec.RealPrefix, "real_prefix")
	if err != nil {
		return normalizedTarget{}, err
	}
	if prefix.Bits() != 32 {
		return normalizedTarget{}, fmt.Errorf("real_prefix %q must be a single host (/32)", spec.RealPrefix)
	}
	users := make([]uint64, 0, len(spec.AllowedUserIDs))
	seenUsers := make(map[uint64]struct{}, len(spec.AllowedUserIDs))
	for _, id := range spec.AllowedUserIDs {
		if id == 0 {
			return normalizedTarget{}, errors.New("allowed_user_ids must be non-zero")
		}
		if _, ok := seenUsers[id]; ok {
			continue
		}
		seenUsers[id] = struct{}{}
		users = append(users, id)
	}
	if len(users) == 0 {
		return normalizedTarget{}, errors.New("at least one allowed user is required")
	}
	sort.Slice(users, func(i, j int) bool { return users[i] < users[j] })
	if len(spec.Permissions) == 0 {
		return normalizedTarget{}, errors.New("at least one permission is required")
	}
	permissions := make([]TargetPermission, 0, len(spec.Permissions))
	seenPermissions := make(map[string]struct{}, len(spec.Permissions))
	for i, permission := range spec.Permissions {
		protocolName, err := overlayacl.ParseProtocol(permission.Protocol)
		if err != nil {
			return normalizedTarget{}, fmt.Errorf("permission %d: %w", i+1, err)
		}
		ports, err := overlayacl.ParsePorts(protocolName, permission.Ports)
		if err != nil {
			return normalizedTarget{}, fmt.Errorf("permission %d: %w", i+1, err)
		}
		normalizedPorts := "any"
		if len(ports) > 0 {
			normalizedPorts = strings.Join(ports, ",")
		}
		key := string(protocolName) + "|" + normalizedPorts
		if _, ok := seenPermissions[key]; ok {
			continue
		}
		seenPermissions[key] = struct{}{}
		permissions = append(permissions, TargetPermission{
			Protocol: string(protocolName),
			Ports:    normalizedPorts,
		})
	}
	if len(permissions) == 0 {
		return normalizedTarget{}, errors.New("at least one permission is required")
	}
	return normalizedTarget{
		name:         name,
		realAddr:     prefix.Addr(),
		allowedUsers: users,
		permissions:  permissions,
		enabled:      spec.Enabled,
	}, nil
}

func normalizeTargetName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("name is required")
	}
	if utf8.RuneCountInString(name) > maxTargetNameLen {
		return "", fmt.Errorf("name must be at most %d characters", maxTargetNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("name must not contain control characters")
		}
	}
	return name, nil
}

func targetView(t *target, virtual string) TargetView {
	return TargetView{
		ID:             t.id,
		Name:           t.name,
		RealPrefix:     netip.PrefixFrom(t.realAddr, 32).String(),
		VirtualPrefix:  virtual,
		AllowedUserIDs: slices.Clone(t.allowedUsers),
		Permissions:    cloneTargetPermissions(t.permissions),
		Enabled:        t.enabled,
	}
}

func cloneTargetPermissions(in []TargetPermission) []TargetPermission {
	if len(in) == 0 {
		return nil
	}
	out := make([]TargetPermission, len(in))
	copy(out, in)
	return out
}

// clientTargetsLocked returns the enabled targets the binding's user may
// access. Clients only receive the display name and derived virtual address;
// the real LAN address and user list stay on the center.
func (c *Controller) clientTargetsLocked(binding *clientBinding) []*protocol.OverlayTarget {
	if binding == nil || binding.userID == 0 {
		return nil
	}
	var out []*protocol.OverlayTarget
	for _, network := range binding.networks {
		gw := c.gateways[network]
		if gw == nil {
			continue
		}
		for _, target := range c.targets[network] {
			if !target.enabled || !slices.Contains(target.allowedUsers, binding.userID) {
				continue
			}
			virtual, ok := c.targetVirtualAddrLocked(network, target.realAddr)
			if !ok {
				continue
			}
			out = append(out, &protocol.OverlayTarget{
				Id:             target.id,
				NetworkUid:     network,
				Name:           target.name,
				VirtualAddress: virtual.String(),
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].GetNetworkUid() != out[j].GetNetworkUid() {
			return out[i].GetNetworkUid() < out[j].GetNetworkUid()
		}
		return out[i].GetId() < out[j].GetId()
	})
	return out
}

// targetVirtualAddrLocked maps a real target through the gateway registered
// for the network. Callers must hold c.mu.
func (c *Controller) targetVirtualAddrLocked(networkUID uint64, real netip.Addr) (netip.Addr, bool) {
	gw := c.gateways[networkUID]
	if gw == nil {
		return netip.Addr{}, false
	}
	for realPrefix, virtualPrefix := range gw.prefixes {
		if !realPrefix.Contains(real) {
			continue
		}
		mapped, err := overlay.MapAddr(real, realPrefix, virtualPrefix)
		if err != nil {
			continue
		}
		return mapped, true
	}
	return netip.Addr{}, false
}

// targetGovernsLocked reports whether an administrator target mapping covers a
// virtual destination. Such destinations must not fall back to the legacy
// gateway-provided any/any target allow.
func (c *Controller) targetGovernsLocked(networkUID uint64, dest netip.Addr) bool {
	for _, target := range c.targets[networkUID] {
		virtual, ok := c.targetVirtualAddrLocked(networkUID, target.realAddr)
		if ok && virtual == dest {
			return true
		}
	}
	return false
}

// appendTargetACLLocked expands allowed users to the devices currently joined
// to the network and appends the resulting allow rules to a gateway sync
// response. Callers must hold c.mu.
func (c *Controller) appendTargetACLLocked(networkUID uint64, resp *protocol.OverlayGatewaySyncResponse) {
	targets := c.targets[networkUID]
	if len(targets) == 0 {
		return
	}
	devicesByUser := make(map[uint64][]uint64)
	for _, binding := range c.clients {
		if binding.peerID == "" || binding.userID == 0 || !slices.Contains(binding.networks, networkUID) {
			continue
		}
		devicesByUser[binding.userID] = append(devicesByUser[binding.userID], binding.deviceID)
	}
	for _, target := range targets {
		if !target.enabled {
			continue
		}
		virtual, ok := c.targetVirtualAddrLocked(networkUID, target.realAddr)
		if !ok {
			continue
		}
		devices := make([]uint64, 0)
		for _, userID := range target.allowedUsers {
			devices = append(devices, devicesByUser[userID]...)
		}
		sort.Slice(devices, func(i, j int) bool { return devices[i] < devices[j] })
		devices = slices.Compact(devices)
		if len(devices) == 0 {
			// A target with no currently joined authorized device is denied.
			continue
		}
		dest := netip.PrefixFrom(virtual, 32).String()
		for _, permission := range target.permissions {
			resp.Acl = append(resp.Acl, &protocol.OverlayAclRule{
				NetworkUid: networkUID,
				DeviceIds:  slices.Clone(devices),
				DestPrefix: dest,
				Protocol:   permission.Protocol,
				Ports:      permission.Ports,
				Action:     string(overlayacl.ActionAllow),
				Enabled:    true,
				Revision:   c.revision,
			})
		}
	}
}
