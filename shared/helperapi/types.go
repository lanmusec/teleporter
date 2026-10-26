// Package helperapi defines the local control contract between the overlay
// engine and the privileged net-helper. Packet data never crosses this RPC; it
// uses the separate binary conduit defined by shared/netconduit.
package helperapi

const (
	// ProtocolVersion is exchanged in the control-channel hello. The helper
	// accepts both this version and LegacyProtocolVersion and echoes the
	// client-requested version so older engines keep working.
	ProtocolVersion       = "1.1"
	LegacyProtocolVersion = "1.0"
)

const (
	// CapabilityTargetRoutesV1 permits per-target /32 capture routes with a
	// virtual-address fallback when a real address conflicts with a local route.
	CapabilityTargetRoutesV1 = "target-routes-v1"
)

const (
	AccessModeReal    = "real"
	AccessModeVirtual = "virtual"
)

const (
	RouteStateActive      = "active"
	RouteStateFallback    = "fallback"
	RouteStateUnavailable = "unavailable"
)

type HelloParams struct {
	ProtocolVersion string `json:"protocol_version"`
	AppVersion      string `json:"app_version"`
}

type HelloResult struct {
	ProtocolVersion string   `json:"protocol_version"`
	Version         string   `json:"version"`
	Platform        string   `json:"platform"`
	Capabilities    []string `json:"capabilities,omitempty"`
}

// TargetRoutePlan asks the helper to install a host route for one center
// target. VirtualAddress is always routable through the base overlay prefixes;
// RealAddress is optional and only available when the center recommends real
// access. The helper may still fall back to the virtual address when the real
// /32 conflicts with a local route.
type TargetRoutePlan struct {
	TargetID       uint64 `json:"target_id"`
	NetworkUID     uint64 `json:"network_uid"`
	VirtualAddress string `json:"virtual_address"`
	RealAddress    string `json:"real_address,omitempty"`
	PreferVirtual  bool   `json:"prefer_virtual"`
}

// TargetRouteResult is the helper's final access decision. The engine and UI
// treat this as authoritative for the current capture.
type TargetRouteResult struct {
	TargetID      uint64 `json:"target_id"`
	NetworkUID    uint64 `json:"network_uid"`
	AccessAddress string `json:"access_address"`
	AccessMode    string `json:"access_mode"`
	RouteState    string `json:"route_state"`
	Reason        string `json:"reason,omitempty"`
}

type UpdateTargetRoutesParams struct {
	Targets []TargetRoutePlan `json:"targets"`
}

type UpdateTargetRoutesResult struct {
	Targets []TargetRouteResult `json:"targets"`
}

// StartRequest installs the capture for one overlay session. The helper owns
// the TUN, address, routes and conduit endpoint; the engine only supplies the
// center-authorized virtual IP/prefixes and target route plans.
type StartRequest struct {
	VirtualIP string            `json:"virtual_ip"`
	Routes    []string          `json:"routes"`
	TunName   string            `json:"tun_name"`
	MTU       int               `json:"mtu"`
	Targets   []TargetRoutePlan `json:"targets,omitempty"`
}

type StartResult struct {
	Interface    string              `json:"interface"`
	Conduit      string              `json:"conduit"`
	Token        string              `json:"token"`
	VirtualIP    string              `json:"virtual_ip"`
	Routes       []string            `json:"routes"`
	MTU          int                 `json:"mtu"`
	Capabilities []string            `json:"capabilities,omitempty"`
	Targets      []TargetRouteResult `json:"targets,omitempty"`
}

type Status struct {
	Version      string              `json:"version"`
	Platform     string              `json:"platform"`
	State        string              `json:"state"`
	VirtualIP    string              `json:"virtual_ip,omitempty"`
	Interface    string              `json:"interface,omitempty"`
	Routes       []string            `json:"routes,omitempty"`
	Conduit      string              `json:"conduit,omitempty"`
	MTU          int                 `json:"mtu,omitempty"`
	Capabilities []string            `json:"capabilities,omitempty"`
	Targets      []TargetRouteResult `json:"targets,omitempty"`
	BytesUp      uint64              `json:"bytes_up"`
	BytesDown    uint64              `json:"bytes_down"`
	PacketsUp    uint64              `json:"packets_up"`
	PacketsDown  uint64              `json:"packets_down"`
	Message      string              `json:"message,omitempty"`
}
