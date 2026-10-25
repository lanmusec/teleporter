// Package helperapi defines the local control contract between the overlay
// engine and the privileged net-helper. Packet data never crosses this RPC; it
// uses the separate binary conduit defined by shared/netconduit.
package helperapi

const (
	// ProtocolVersion is exchanged in the control-channel hello.
	ProtocolVersion = "1.0"
)

type HelloParams struct {
	ProtocolVersion string `json:"protocol_version"`
	AppVersion      string `json:"app_version"`
}

type HelloResult struct {
	ProtocolVersion string `json:"protocol_version"`
	Version         string `json:"version"`
	Platform        string `json:"platform"`
}

// StartRequest installs the capture for one overlay session. The helper owns
// the TUN, address, routes and conduit endpoint; the engine only supplies the
// center-authorized virtual IP/prefixes.
type StartRequest struct {
	VirtualIP string   `json:"virtual_ip"`
	Routes    []string `json:"routes"`
	TunName   string   `json:"tun_name"`
	MTU       int      `json:"mtu"`
}

type StartResult struct {
	Interface string   `json:"interface"`
	Conduit   string   `json:"conduit"`
	Token     string   `json:"token"`
	VirtualIP string   `json:"virtual_ip"`
	Routes    []string `json:"routes"`
	MTU       int      `json:"mtu"`
}

type Status struct {
	Version     string   `json:"version"`
	Platform    string   `json:"platform"`
	State       string   `json:"state"`
	VirtualIP   string   `json:"virtual_ip,omitempty"`
	Interface   string   `json:"interface,omitempty"`
	Routes      []string `json:"routes,omitempty"`
	Conduit     string   `json:"conduit,omitempty"`
	MTU         int      `json:"mtu,omitempty"`
	BytesUp     uint64   `json:"bytes_up"`
	BytesDown   uint64   `json:"bytes_down"`
	PacketsUp   uint64   `json:"packets_up"`
	PacketsDown uint64   `json:"packets_down"`
	Message     string   `json:"message,omitempty"`
}
