package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
	"github.com/lanmusec/teleporter/shared/version"
)

// OverlayRevoker drops the overlay binding of a revoked device so gateways stop
// forwarding before the next lease/gateway sync.
type OverlayRevoker interface {
	ReleaseDevice(deviceID uint64) bool
}

// OverlaySessionStatus reports whether a device row has an active session.
type OverlaySessionStatus interface {
	SessionStatus(userID, deviceID uint64) bool
}

// OverlayAccessGrantManager stores per-network LAN access grants and derives
// their user-based access rules for gateway sync.
type OverlayAccessGrantManager interface {
	ListNetworkAccessGrants(networkUID uint64) ([]overlayapi.AccessGrantView, uint64)
	ReplaceNetworkAccessGrants(networkUID uint64, grants []overlayapi.AccessGrantSpec) ([]overlayapi.AccessGrantView, uint64, error)
}

// OverlayMembership drops overlay state when network membership or a gateway
// Node changes. All methods are best effort from the HTTP layer's perspective.
type OverlayMembership interface {
	RemoveNetworkBindings(networkUID uint64, deviceIDs []uint64) ([]uint64, uint64)
	RemoveNetwork(networkUID uint64) (int, bool, uint64)
	RemoveGateway(networkUID uint64, peerID string) bool
}

// OverlayInspector exposes the current persisted overlay snapshot for the
// read-only virtual-address view. The controller serializes all networks; the
// HTTP layer filters it to the network the caller is authorized to read.
type OverlayInspector interface {
	Snapshot() ([]byte, uint64, error)
}

// OverlayStatus exposes aggregate overlay state for the public health view.
type OverlayStatus interface {
	Stats(onlineSince time.Time) overlayapi.Stats
}

// Options holds the construction parameters for the management API.
type Options struct {
	Store               store.Store
	Log                 *slog.Logger
	Auth                AuthConfig
	PeerID              string
	EnrollEndpoints     []string
	OverlayStatus       OverlayStatus             // optional
	OverlayGatewayTTL   time.Duration             // site online cutoff for healthz
	OverlayRevoker      OverlayRevoker            // optional
	OverlaySessions     OverlaySessionStatus      // optional
	OverlayAccessGrants OverlayAccessGrantManager // optional
	OverlayMembership   OverlayMembership         // optional
	OverlayInspector    OverlayInspector          // optional
}

// Handler provides the management API: single-tenant, multi-user. System
// administrators manage all users/networks/relay configuration/global audit; any
// logged-in user can create networks and become an owner; owners manage network
// members/gateway invites/nodes/configuration; users added to a network are
// read-only members; non-members always get 404.
//
// Authentication accepts only Cookie sessions (no Bearer/API Token). Except for
// GET /v1/healthz and local login/logout, all /v1/* require a session; every
// request reads the role and disabled state from the users table.
func Handler(opts Options) (http.Handler, error) {
	if opts.Store == nil {
		return nil, errors.New("store: required")
	}
	if opts.Log == nil {
		return nil, errors.New("log: required")
	}
	authState, err := newAuthState(opts.Auth, opts.Store, opts.Log)
	if err != nil {
		return nil, err
	}

	s := opts.Store
	log := opts.Log

	// healthz exposes configurable enroll endpoints: when unset they must encode as
	// [] (not null), which the console uses to decide whether install commands can be composed.
	enrollEndpoints := opts.EnrollEndpoints
	if enrollEndpoints == nil {
		enrollEndpoints = []string{}
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		rev, err := s.Revision(r.Context())
		if err != nil {
			storeErr(w, log, "healthz revision", err)
			return
		}
		body := map[string]any{
			"status":           "ok",
			"version":          version.Version,
			"revision":         rev,
			"peer_id":          opts.PeerID,
			"enroll_endpoints": enrollEndpoints,
		}
		if opts.OverlayStatus != nil {
			ttl := opts.OverlayGatewayTTL
			if ttl <= 0 {
				ttl = 90 * time.Second
			}
			body["overlay"] = opts.OverlayStatus.Stats(time.Now().Add(-ttl))
		}
		writeJSON(w, http.StatusOK, body)
	})

	// —— Auth (public + session management) ——
	mux.HandleFunc("POST /v1/auth/local/login", authState.handleLocalLogin)
	mux.HandleFunc("POST /v1/logout", authState.handleLogout)
	mux.HandleFunc("GET /v1/auth/me", authState.handleMe)
	mux.HandleFunc("PUT /v1/auth/password", authState.handleChangePassword)

	registerUserRoutes(mux, authState, opts.OverlayRevoker, log)
	registerNetworkRoutes(mux, authState, opts.OverlayMembership, opts.OverlayInspector, log)
	registerMemberRoutes(mux, authState, opts.OverlayMembership, log)
	registerUserDeviceRoutes(mux, authState, opts.OverlayRevoker, opts.OverlaySessions, log)
	registerNetworkAccessGrantRoutes(mux, authState, opts.OverlayAccessGrants, log)
	registerGatewayInviteRoutes(mux, authState, log)
	registerDisplayNameRoutes(mux, authState, log)
	registerAuditRoutes(mux, authState, log)

	// —— Relays (list visible to logged-in users; configuration admin-only) ——
	mux.HandleFunc("GET /v1/relays", func(w http.ResponseWriter, r *http.Request) {
		relays, err := s.ListRelays(r.Context())
		if err != nil {
			storeErr(w, log, "list relays", err)
			return
		}
		if relays == nil {
			relays = []store.Relay{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"relays": relays})
	})

	mux.HandleFunc("GET /v1/relays/config", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		rc, err := s.GetRelayConfig(r.Context())
		if err != nil {
			storeErr(w, log, "get relay config", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"config": rc})
	})

	mux.HandleFunc("PUT /v1/relays/config", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireAdmin(w, r)
		if !ok {
			return
		}
		var rc store.RelayConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&rc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := validateRelayConfig(rc); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.UpdateRelayConfig(r.Context(), rc); err != nil {
			storeErr(w, log, "update relay config", err)
			return
		}
		authState.audit(r, "relay.config", "relay-config", map[string]any{
			"region": rc.Region, "max_reservations": rc.MaxReservations,
			"circuit_duration_sec": rc.CircuitDurationSec, "circuit_data_bytes": rc.CircuitDataBytes,
		})
		log.Info("relay config updated",
			"user", si.User.Username,
			"region", rc.Region, "max_reservations", rc.MaxReservations,
			"circuit_duration_sec", rc.CircuitDurationSec, "circuit_data_bytes", rc.CircuitDataBytes)
		writeJSON(w, http.StatusOK, map[string]any{"config": rc})
	})

	return authState.wrap(mux), nil
}

func validateRelayConfig(rc store.RelayConfig) error {
	if rc.Region == "" {
		return errors.New("region: required")
	}
	if rc.MaxReservations == 0 {
		return errors.New("max_reservations: must be positive")
	}
	if err := validateCircuitLimit(rc.CircuitDurationSec, rc.CircuitDataBytes); err != nil {
		return err
	}
	return nil
}

// validateCircuitLimit validates the per-circuit limits. 0 means unlimited;
// libp2p's RelayLimit cannot express "duration only or traffic only" (either
// field being 0 makes circuits expire immediately), so both must be 0 or both
// positive.
func validateCircuitLimit(durationSec uint32, dataBytes uint64) error {
	if durationSec == 0 && dataBytes == 0 {
		return nil
	}
	if durationSec == 0 || dataBytes == 0 {
		return errors.New("circuit_duration_sec and circuit_data_bytes: must both be 0 (unlimited) or both positive")
	}
	if dataBytes > math.MaxInt64 {
		return errors.New("circuit_data_bytes: too large")
	}
	return nil
}

func storeErr(w http.ResponseWriter, log *slog.Logger, msg string, err error) {
	log.Error("httpapi "+msg, "err", err)
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
