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
		listen      = flag.String("listen", "/ip4/0.0.0.0/udp/14501/quic-v1", "center libp2p listen multiaddr")
		identityKey = flag.String("identity-key", "/tmp/tp-overlay-center.key", "libp2p identity key")
		stateFile   = flag.String("state-file", "/tmp/tp-overlay-center.json", "peer id/addrs state for gateways/clients")
		networks    = flag.String("networks", "100,101", "comma-separated test network UIDs authorized for clients")
		deviceID    = flag.Uint64("device-id", 1, "test device id returned by the PoC authenticator")
		renew       = flag.Duration("renew", 30*time.Second, "renew interval returned to clients")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	testNetworks, err := parseNetworks(*networks)
	if err != nil {
		fatal(fmt.Errorf("networks: %w", err))
	}
	if *deviceID == 0 {
		fatal(fmt.Errorf("device-id must be positive"))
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
	})
	if err != nil {
		fatal(fmt.Errorf("controller: %w", err))
	}
	server, err := overlayapi.NewServer(overlayapi.ServerOptions{
		Host:       node.Host,
		Controller: controller,
		// PoC only: every client is the same test device and every gateway is
		// trusted. The real tcenter path is wired in center/internal/app.
		AuthenticateClient: func(_ context.Context, remote peer.ID, _ *protocol.DeviceAuth, _ devicecred.Action) (overlayapi.Identity, error) {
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

	fmt.Printf("overlay center ready peer_id=%s state=%s addrs=%v\n", state.PeerID, *stateFile, state.Addrs)
	fmt.Println("WARNING: permissive PoC authentication; do not expose this service")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	fmt.Println("overlay center stopping")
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
