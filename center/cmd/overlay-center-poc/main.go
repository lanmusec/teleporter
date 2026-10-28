// Command overlay-center-poc runs the center overlay control plane with a
// permissive PoC authenticator. It exists only to drive the gateway/client
// data-plane PoCs until real tcenter enrollment is wired end-to-end.
//
// It speaks the real /teleporter/overlay/1.0.0 protocol and uses the real
// overlayapi controller/address planner; only authentication is replaced by a
// static test identity.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/lanmusec/teleporter/center/internal/overlay"
	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
)

type centerState struct {
	PeerID string   `json:"peer_id"`
	Addrs  []string `json:"addrs"`
}

func main() {
	var (
		listen       = flag.String("listen", "/ip4/0.0.0.0/udp/14501/quic-v1", "center libp2p listen multiaddr")
		identityKey  = flag.String("identity-key", "/tmp/tp-overlay-center.key", "libp2p identity key")
		stateFile    = flag.String("state-file", "/tmp/tp-overlay-center.json", "peer id/addrs state for gateways/clients")
		networks     = flag.String("networks", "100,101", "comma-separated test network UIDs authorized for clients")
		deviceID     = flag.Uint64("device-id", 1, "test device id returned by the PoC authenticator")
		renew        = flag.Duration("renew", 30*time.Second, "renew interval returned to clients")
		leaseTTL     = flag.Duration("lease-ttl", 0, "client lease TTL; 0 disables the sweeper (PoC/E2E use a few seconds)")
		sweep        = flag.Duration("sweep-interval", time.Second, "lease sweeper interval")
		aclFile      = flag.String("acl-file", "", "JSON array of administrator ACL rules (PoC)")
		overlayState = flag.String("overlay-state", "", "overlay controller snapshot file for restart rehydration (PoC)")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	testNetworks, err := parseNetworks(*networks)
	if err != nil {
		fatal(fmt.Errorf("networks: %w", err))
	}
	adminACL, err := loadACLFile(*aclFile)
	if err != nil {
		fatal(err)
	}
	if len(adminACL) > 0 {
		logger.Info("loaded administrator ACL", "rules", len(adminACL), "file", *aclFile)
	}
	if *deviceID == 0 {
		fatal(fmt.Errorf("device-id must be positive"))
	}
	if *leaseTTL < 0 {
		fatal(fmt.Errorf("lease-ttl must not be negative"))
	}
	if *sweep <= 0 {
		fatal(fmt.Errorf("sweep-interval must be positive"))
	}
	if *leaseTTL > 0 && *leaseTTL < *renew*2 {
		logger.Warn("lease ttl is shorter than two renew intervals; clients may expire between heartbeats",
			"lease_ttl", *leaseTTL, "renew", *renew)
	}
	if err := os.MkdirAll(filepath.Dir(*identityKey), 0o700); err != nil {
		fatal(fmt.Errorf("identity key dir: %w", err))
	}

	node, err := p2p.New(p2p.Options{
		IdentityKeyPath: *identityKey,
		ListenAddrs:     []string{*listen},
		Logger:          logger,
	})
	if err != nil {
		fatal(fmt.Errorf("p2p: %w", err))
	}
	defer node.Close()

	pools, err := overlay.NewPools(
		netip.MustParsePrefix("10.240.0.0/12"),
		netip.MustParsePrefix("10.240.0.0/16"),
		netip.MustParsePrefix("10.241.0.0/16"),
		[]netip.Prefix{netip.MustParsePrefix("10.240.255.0/24")},
	)
	if err != nil {
		fatal(fmt.Errorf("pools: %w", err))
	}
	controller, err := overlayapi.New(overlayapi.Options{
		Pools:         pools,
		RenewInterval: *renew,
		ACL:           adminACL,
		Signer:        node.PrivateKey(),
	})
	if err != nil {
		fatal(fmt.Errorf("controller: %w", err))
	}
	if *overlayState != "" {
		data, err := os.ReadFile(*overlayState)
		switch {
		case err == nil:
			if err := controller.Restore(data); err != nil {
				fatal(fmt.Errorf("restore overlay state: %w", err))
			}
			logger.Info("overlay state restored",
				"path", *overlayState, "revision", controller.Revision())
		case os.IsNotExist(err):
			logger.Info("overlay state absent; starting empty", "path", *overlayState)
		default:
			fatal(fmt.Errorf("read overlay state: %w", err))
		}
		stopStateSaver := startOverlayStateSaver(ctx, logger, controller, *overlayState, time.Second)
		defer stopStateSaver()
	}
	var deviceRevoked atomic.Bool
	server, err := overlayapi.NewServer(overlayapi.ServerOptions{
		Host:       node.Host,
		Controller: controller,
		// PoC only: every client is the same test device and every gateway is
		// trusted. The real tcenter path is wired in center/internal/app.
		// SIGUSR1 models an admin revocation: further joins/heartbeats must be
		// rejected rather than silently recreating the binding.
		AuthenticateClient: func(_ context.Context, remote peer.ID, _ *protocol.DeviceAuth, _ devicecred.Action) (overlayapi.Identity, error) {
			if deviceRevoked.Load() {
				return overlayapi.Identity{}, &overlayapi.Error{
					Code:    protocol.OverlayError_CODE_DEVICE_REVOKED,
					Message: "test device revoked",
				}
			}
			return overlayapi.Identity{DeviceID: *deviceID, PeerID: remote, Networks: testNetworks}, nil
		},
		AuthenticateGateway: func(context.Context, peer.ID, *protocol.OverlayGatewayRegisterRequest) error {
			return nil
		},
		Logger: logger,
	})
	if err != nil {
		fatal(fmt.Errorf("server: %w", err))
	}
	server.Start()
	defer server.Close()

	if *leaseTTL > 0 {
		go runLeaseSweeper(ctx, logger, controller, *leaseTTL, *sweep)
	}
	go runRevokeSignal(ctx, logger, controller, *deviceID, &deviceRevoked)

	state := centerState{PeerID: node.Host.ID().String()}
	for _, addr := range node.Host.Addrs() {
		value := addr.String()
		if !strings.Contains(value, "/ip4/") || strings.Contains(value, "/ip4/127.") {
			continue
		}
		state.Addrs = append(state.Addrs, value)
	}
	if len(state.Addrs) == 0 {
		state.Addrs = node.AddrStrings()
	}
	if err := writeState(*stateFile, state); err != nil {
		fatal(fmt.Errorf("write state: %w", err))
	}

	fmt.Printf("overlay center ready peer_id=%s state=%s addrs=%v lease_ttl=%s\n",
		state.PeerID, *stateFile, state.Addrs, *leaseTTL)
	fmt.Printf("WARNING: permissive PoC authentication; do not expose this service\n")

	<-ctx.Done()
	fmt.Println("overlay center stopping")
}

// startOverlayStateSaver atomically writes the overlay controller snapshot on
// an interval and once at shutdown. The returned stop func waits for the final
// write.
func startOverlayStateSaver(ctx context.Context, logger *slog.Logger, controller *overlayapi.Controller, path string, interval time.Duration) func() {
	saveCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		save := func() {
			data, revision, err := controller.Snapshot()
			if err != nil {
				logger.Warn("overlay state snapshot", "err", err)
				return
			}
			tmp := path + ".tmp"
			if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
				logger.Warn("overlay state write", "path", tmp, "err", err)
				return
			}
			if err := os.Rename(tmp, path); err != nil {
				logger.Warn("overlay state rename", "path", path, "err", err)
				return
			}
			logger.Debug("overlay state saved", "revision", revision, "bytes", len(data))
		}
		save()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-saveCtx.Done():
				save()
				return
			case <-ctx.Done():
				save()
				return
			case <-ticker.C:
				save()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// runLeaseSweeper expires client bindings whose last heartbeat is older than
// ttl. Gateways observe the removal on their next gateway_sync.
func runLeaseSweeper(ctx context.Context, logger *slog.Logger, controller *overlayapi.Controller, ttl, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			expired := controller.ExpireClients(now.Add(-ttl))
			if len(expired) > 0 {
				logger.Info("overlay client leases expired",
					"devices", expired, "revision", controller.Revision())
			}
		}
	}
}

// runRevokeSignal lets an operator/E2E revoke the test device without stopping
// the center. This is test wiring; real revocation comes from the admin API.
func runRevokeSignal(ctx context.Context, logger *slog.Logger, controller *overlayapi.Controller, deviceID uint64, revoked *atomic.Bool) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1)
	defer signal.Stop(signals)
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			revoked.Store(true)
			if controller.ReleaseDevice(deviceID) {
				logger.Info("overlay device revoked",
					"device_id", deviceID, "revision", controller.Revision())
			} else {
				logger.Warn("overlay device revoke: no active binding", "device_id", deviceID)
			}
		}
	}
}

type aclRuleFile struct {
	NetworkUID uint64   `json:"network_uid"`
	DeviceIDs  []uint64 `json:"device_ids"`
	SrcPrefix  string   `json:"src_prefix"`
	DestPrefix string   `json:"dest_prefix"`
	Protocol   string   `json:"protocol"`
	Ports      string   `json:"ports"`
	Action     string   `json:"action"`
	Enabled    bool     `json:"enabled"`
}

func loadACLFile(path string) ([]*protocol.OverlayAclRule, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("acl-file: %w", err)
	}
	var entries []aclRuleFile
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("acl-file: %w", err)
	}
	rules := make([]*protocol.OverlayAclRule, 0, len(entries))
	for i, entry := range entries {
		if entry.DestPrefix == "" {
			return nil, fmt.Errorf("acl-file rule %d: dest_prefix is required", i+1)
		}
		rules = append(rules, &protocol.OverlayAclRule{
			NetworkUid: entry.NetworkUID,
			DeviceIds:  entry.DeviceIDs,
			SrcPrefix:  entry.SrcPrefix,
			DestPrefix: entry.DestPrefix,
			Protocol:   entry.Protocol,
			Ports:      entry.Ports,
			Action:     entry.Action,
			Enabled:    entry.Enabled,
		})
	}
	return rules, nil
}

func parseNetworks(value string) ([]uint64, error) {
	var out []uint64
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		network, err := strconv.ParseUint(part, 10, 64)
		if err != nil || network == 0 {
			return nil, fmt.Errorf("invalid network UID %q", part)
		}
		out = append(out, network)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one network UID is required")
	}
	return out, nil
}

func writeState(path string, state centerState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "overlay-center-poc:", err)
	os.Exit(1)
}
