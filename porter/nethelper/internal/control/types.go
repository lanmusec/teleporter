// Package control implements the net-helper RPC server, authentication,
// single-session lease, journal, and recovery. Platform backends provide the
// actual TUN, route, and DNS operations through Backend.
package control

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"time"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

type Warning struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// AppliedState is what the helper actually installed. It is persisted in the
// journal so a restarted helper can remove its own routes, DNS servers, and
// interface without touching user changes.
type AppliedState struct {
	Interface string          `json:"interface,omitempty"`
	Routes    []string        `json:"routes,omitempty"`
	DNS       []string        `json:"dns,omitempty"`
	Warnings  []Warning       `json:"warnings,omitempty"`
	Details   json.RawMessage `json:"details,omitempty"`
}

type RestoreResult struct {
	Conflicts []string
	Warnings  []Warning
}

// Backend performs privileged changes. Apply is transactional:
//   - on success it returns the active state;
//   - on error with a nil state, the previous state is unchanged;
//   - on error with a non-nil state, partial changes may exist and the caller
//     must persist a conflict and let the user or recovery restore them.
type Backend interface {
	Preflight(ctx context.Context) error
	Snapshot(ctx context.Context, cfg *model.Normalized) (json.RawMessage, error)
	Apply(ctx context.Context, cfg *model.Normalized, previous *AppliedState) (*AppliedState, error)
	Restore(ctx context.Context, cfg model.Config, snapshot json.RawMessage, applied *AppliedState) (RestoreResult, error)
}

// Checker is optional. It detects external route/DNS changes without modifying
// them; conflicts put the helper into the conflict phase.
type Checker interface {
	Check(ctx context.Context, cfg *model.Normalized, applied *AppliedState) ([]string, error)
}

// StatsProvider is optional. It supplies datapath counters for status without
// exposing mutable datapath internals to the control layer.
type StatsProvider interface {
	Stats() any
}

type AuthConfig struct {
	// TokenHash is sha256(token) for a single shared token.
	TokenHash []byte
	// TokenDir contains one sha256(token) file per local peer identity (UID or
	// Windows SID). TokenDir is the production mode.
	TokenDir string
	// PeerID identifies the connected local user; required with TokenDir.
	PeerID func(net.Conn) (string, bool)
}

type Config struct {
	StateDir string
	Version  string
	Platform string
	Auth     AuthConfig
	Logger   *slog.Logger

	HeartbeatTimeout  time.Duration
	RestoreGrace      time.Duration
	OperationTimeout  time.Duration
	ReconcileInterval time.Duration
}

type Status struct {
	Version         string          `json:"version"`
	ProtocolVersion string          `json:"protocol_version"`
	Platform        string          `json:"platform"`
	State           string          `json:"state"`
	Config          *model.Config   `json:"config,omitempty"`
	Interface       string          `json:"interface,omitempty"`
	Routes          []string        `json:"routes,omitempty"`
	DNS             []string        `json:"dns,omitempty"`
	Warnings        []Warning       `json:"warnings,omitempty"`
	Conflicts       []string        `json:"conflicts,omitempty"`
	Stats           json.RawMessage `json:"stats,omitempty"`
	Message         string          `json:"message,omitempty"`
	FakeIPCIDR      string          `json:"fake_ip_cidr"`
	TunAddress      string          `json:"tun_address"`
	DNSAddr         string          `json:"dns_addr"`
	MTU             int             `json:"mtu"`
}
