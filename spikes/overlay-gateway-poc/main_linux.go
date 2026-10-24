//go:build linux

// Command overlay-gateway-poc validates the L3 overlay data path on Linux:
//
//	synthetic: synthetic client -> embedded relay -> gateway TUN -> DNAT/SNAT -> LAN target
//	gateway:   relay + gateway TUN/NAT; writes a circuit address for a client process
//	client:    client TUN packet pump -> relay -> gateway (run inside a netns)
//
// The gateway creates a dedicated TUN and nft table, enables ip_forward
// temporarily, and restores the host state on exit. The synthetic mode sends
// ICMP and TCP probes; the gateway/client modes are driven by real traffic
// (ping/curl) from a client network namespace.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuitclient "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
	"golang.org/x/sys/unix"

	tpproto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/regclient"
)

const (
	streamProto = protocol.ID("/teleporter/overlay-poc/1.0.0")
	clientPool  = "10.240.0.0/16"
	clientRoute = "10.241.0.0/16"
	tunAddr     = "10.240.255.1/32"
	tunRoute    = "10.240.0.0/16"
	defaultMTU  = 1350
	nftTable    = "tpovl"
	defaultMode = "synthetic"
	udpPort     = 47012
)

var udpVirtual = netip.MustParseAddr("10.241.2.90")

type config struct {
	mode          string
	targetReal    netip.Addr
	targetVirtual netip.Addr
	clientIP      netip.Addr
	gatewayIP     netip.Addr
	lanIface      string
	tunName       string
	timeout       time.Duration
	hold          time.Duration
	mtu           int
	relayListen   string
	relayAddrs    []string
	relayHealth   time.Duration
	stateFile     string
	readyFile     string
	udpReal       netip.Addr
	centerState   string
	network       uint64
	networks      []uint64
	realPrefix    string
	region        string
	bindingsFile  string
	syncInterval  time.Duration
	syncWait      time.Duration

	// Real tcenter: clients enroll with a username/password over ClientID and
	// sign overlay requests; gateways enroll with a network token over the
	// registry protocol so the overlay gateway auth can find the Node.
	enrollUser     string
	enrollPassword string
	enrollDevice   string
	enrollToken    string
	gatewayListen  string
}

type gatewayState struct {
	Relay         string   `json:"relay"`
	Relays        []string `json:"relays,omitempty"`
	Circuit       string   `json:"circuit"`
	Circuits      []string `json:"circuits,omitempty"`
	Gateway       string   `json:"gateway"`
	TargetVirtual string   `json:"target_virtual,omitempty"`
	VirtualPrefix string   `json:"virtual_prefix,omitempty"`
	Network       uint64   `json:"network,omitempty"`
}

type clientState struct {
	VirtualIP  string   `json:"virtual_ip"`
	PeerID     string   `json:"peer_id,omitempty"`
	Routes     []string `json:"routes"`
	Gateway    string   `json:"gateway"`
	RelayAddrs []string `json:"relay_addrs"`
}

type centerState struct {
	PeerID string   `json:"peer_id"`
	Addrs  []string `json:"addrs"`
}

func main() {
	var (
		mode          = flag.String("mode", defaultMode, "synthetic|gateway|client")
		targetReal    = flag.String("target-real", "192.168.31.80", "real LAN target IPv4")
		targetVirtual = flag.String("target-virtual", "10.241.2.80", "virtual target IPv4")
		clientIP      = flag.String("client-ip", "10.240.5.7", "client virtual IPv4")
		gatewayIP     = flag.String("gateway-ip", "192.168.31.90", "gateway LAN IPv4 used for SNAT")
		lanIface      = flag.String("lan-if", "ens160", "LAN interface")
		tunName       = flag.String("tun", "tpovl0", "TUN interface name")
		timeout       = flag.Duration("timeout", 20*time.Second, "overall timeout / process lifetime")
		hold          = flag.Duration("hold", 0, "synthetic: keep TUN/NAT state after a failed client")
		mtu           = flag.Int("mtu", defaultMTU, "TUN MTU")
		relayListen   = flag.String("relay-listen", "/ip4/127.0.0.1/udp/0/quic-v1", "embedded relay listen multiaddr (gateway mode requires a fixed port; ignored with -relay-addr)")
		relayAddr     = flag.String("relay-addr", "", "gateway mode: external relay multiaddr including /p2p/<peer-id>; disables the embedded relay")
		relayAddrs    = flag.String("relay-addrs", "", "gateway mode: comma-separated external relay multiaddrs (each with /p2p/<peer-id>); overrides the embedded relay")
		relayHealth   = flag.Duration("relay-health-interval", 2*time.Second, "gateway: external relay health check interval")
		stateFile     = flag.String("state-file", "", "gateway/client state file")
		readyFile     = flag.String("ready-file", "", "client ready file")
		udpReal       = flag.String("udp-real", "", "real LAN UDP echo target; enables the 10.241.2.90 UDP mapping/probe")
		centerState   = flag.String("center-state", "", "overlay center peer/addrs state file")
		network       = flag.Uint64("network", 0, "network UID used for center registration/join")
		networks      = flag.String("networks", "", "comma-separated network UIDs for multi-client join")
		realPrefix    = flag.String("real-prefix", "", "real LAN prefix registered with the center (gateway mode)")
		region        = flag.String("region", "poc", "gateway region reported to the center")
		bindingsFile  = flag.String("bindings-file", "", "gateway sync snapshot file (center mode)")
		syncInterval  = flag.Duration("sync-interval", time.Second, "gateway sync retry/idle interval after a response")
		syncWait      = flag.Duration("sync-wait", 5*time.Second, "gateway sync long-poll wait for a revision change (0 disables)")
		enrollUser    = flag.String("enroll-user", "", "real tcenter username used by client enrollment")
		enrollPass    = flag.String("enroll-password", "", "real tcenter password used by client enrollment (test only)")
		enrollDevice  = flag.String("enroll-device", "overlay-poc", "device name used by client enrollment")
		enrollToken   = flag.String("enroll-token", "", "real tcenter gateway enrollment token")
		gatewayListen = flag.String("gateway-listen", "", "gateway libp2p listen multiaddr required for tcenter enrollment")
	)
	flag.Parse()

	cfg, err := parseConfig(*targetReal, *targetVirtual, *clientIP, *gatewayIP, *lanIface, *tunName, *timeout)
	if err != nil {
		fatal(err)
	}
	cfg.mode = *mode
	cfg.hold = *hold
	cfg.mtu = *mtu
	cfg.relayListen = *relayListen
	if *relayAddr != "" {
		cfg.relayAddrs = append(cfg.relayAddrs, *relayAddr)
	}
	for _, value := range strings.Split(*relayAddrs, ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		cfg.relayAddrs = append(cfg.relayAddrs, value)
	}
	cfg.relayAddrs = dedupeStrings(cfg.relayAddrs)
	cfg.relayHealth = *relayHealth
	cfg.stateFile = *stateFile
	cfg.readyFile = *readyFile
	cfg.centerState = *centerState
	cfg.network = *network
	cfg.realPrefix = *realPrefix
	cfg.region = *region
	cfg.bindingsFile = *bindingsFile
	cfg.syncInterval = *syncInterval
	cfg.syncWait = *syncWait
	cfg.enrollUser = *enrollUser
	cfg.enrollPassword = *enrollPass
	cfg.enrollDevice = *enrollDevice
	cfg.enrollToken = *enrollToken
	cfg.gatewayListen = *gatewayListen
	if *networks != "" {
		cfg.networks, err = parseNetworkList(*networks)
		if err != nil {
			fatal(err)
		}
	}
	if *udpReal != "" {
		addr, err := netip.ParseAddr(*udpReal)
		if err != nil || !addr.Is4() {
			fatal(fmt.Errorf("udp-real %q is not an IPv4 address", *udpReal))
		}
		cfg.udpReal = addr
	}
	if err := cfg.validate(); err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	switch cfg.mode {
	case "synthetic":
		err = runSynthetic(ctx, cfg, log)
	case "gateway":
		err = runGateway(ctx, cfg, log)
	case "client":
		err = runClientAgent(ctx, cfg, log)
	case "multi-client":
		err = runMultiClientAgent(ctx, cfg, log)
	}
	if err != nil {
		fatal(err)
	}
}

func (c config) validate() error {
	switch c.mode {
	case "synthetic", "gateway", "client", "multi-client":
	default:
		return fmt.Errorf("unknown mode %q", c.mode)
	}
	if c.mtu < 576 || c.mtu > 9000 {
		return fmt.Errorf("mtu %d out of range", c.mtu)
	}
	if c.syncWait < 0 {
		return errors.New("sync-wait must not be negative")
	}
	if c.mode == "gateway" || c.mode == "client" {
		if c.stateFile == "" {
			return errors.New("state-file is required for gateway/client mode")
		}
	}
	if (c.mode == "client" || c.mode == "multi-client") && c.readyFile == "" {
		return fmt.Errorf("ready-file is required for %s mode", c.mode)
	}
	if c.centerState != "" {
		if c.mode == "gateway" && c.network == 0 && c.enrollToken == "" {
			return errors.New("network is required for gateway center registration (or use enroll-token)")
		}
		if c.mode == "multi-client" && c.network == 0 && len(c.networks) == 0 && c.enrollUser == "" {
			return errors.New("network/networks is required for multi-client center join (or use enroll-user)")
		}
		if c.mode == "client" && c.network == 0 && c.enrollUser == "" {
			return errors.New("network is required for client center join (or use enroll-user)")
		}
		if c.mode == "gateway" {
			realPrefix, err := netip.ParsePrefix(c.realPrefix)
			if err != nil || !realPrefix.Addr().Is4() {
				return fmt.Errorf("real-prefix %q is not an IPv4 prefix", c.realPrefix)
			}
			realPrefix = realPrefix.Masked()
			if realPrefix.Bits() < 8 || realPrefix.Bits() > 30 {
				return errors.New("real-prefix must be between /8 and /30")
			}
			if !realPrefix.Contains(c.targetReal) {
				return fmt.Errorf("target-real %s is outside real-prefix %s", c.targetReal, realPrefix)
			}
		}
	}
	if c.enrollUser != "" {
		if c.mode != "client" && c.mode != "multi-client" {
			return errors.New("enroll-user is only supported for client/multi-client")
		}
		if c.centerState == "" {
			return errors.New("enroll-user requires center-state")
		}
		if c.enrollPassword == "" || c.enrollDevice == "" {
			return errors.New("enroll-password and enroll-device are required with enroll-user")
		}
	}
	if c.enrollPassword != "" && c.enrollUser == "" {
		return errors.New("enroll-password requires enroll-user")
	}
	if c.enrollToken != "" {
		if c.mode != "gateway" {
			return errors.New("enroll-token is only supported for gateway mode")
		}
		if c.centerState == "" {
			return errors.New("enroll-token requires center-state")
		}
		if c.gatewayListen == "" {
			return errors.New("gateway-listen is required with enroll-token")
		}
	}
	if c.gatewayListen != "" {
		if c.mode != "gateway" {
			return errors.New("gateway-listen is only supported for gateway mode")
		}
		if _, err := ma.NewMultiaddr(c.gatewayListen); err != nil {
			return fmt.Errorf("gateway-listen: %w", err)
		}
	}
	if len(c.relayAddrs) > 0 {
		if c.mode != "gateway" {
			return errors.New("relay-addr/relay-addrs are only supported for gateway mode")
		}
		if c.relayHealth <= 0 {
			return errors.New("relay-health-interval must be positive")
		}
		for _, relay := range c.relayAddrs {
			if _, err := parseRelayAddr(relay); err != nil {
				return err
			}
		}
	}
	if c.mode == "gateway" && len(c.relayAddrs) == 0 {
		addr, err := ma.NewMultiaddr(c.relayListen)
		if err != nil {
			return fmt.Errorf("relay-listen: %w", err)
		}
		port, err := addr.ValueForProtocol(ma.P_UDP)
		if err != nil {
			return fmt.Errorf("relay-listen must be a UDP multiaddr: %w", err)
		}
		if port == "0" {
			return errors.New("relay-listen must use a fixed UDP port in gateway mode (or set relay-addr)")
		}
	}
	return nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "overlay-gateway-poc:", err)
	os.Exit(1)
}

func parseConfig(realTarget, virtualTarget, client, gateway, lanIface, tunName string, timeout time.Duration) (config, error) {
	parse := func(name, s string) (netip.Addr, error) {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is4() {
			return netip.Addr{}, fmt.Errorf("%s %q is not an IPv4 address", name, s)
		}
		return addr, nil
	}
	targetReal, err := parse("target-real", realTarget)
	if err != nil {
		return config{}, err
	}
	targetVirtual, err := parse("target-virtual", virtualTarget)
	if err != nil {
		return config{}, err
	}
	clientIP, err := parse("client-ip", client)
	if err != nil {
		return config{}, err
	}
	gatewayIP, err := parse("gateway-ip", gateway)
	if err != nil {
		return config{}, err
	}
	if !netip.MustParsePrefix("10.240.0.0/16").Contains(clientIP) {
		return config{}, errors.New("client-ip must be inside 10.240.0.0/16")
	}
	if !netip.MustParsePrefix("10.241.0.0/16").Contains(targetVirtual) {
		return config{}, errors.New("target-virtual must be inside 10.241.0.0/16")
	}
	if lanIface == "" || tunName == "" || len(tunName) > 15 {
		return config{}, errors.New("lan-if and tun must be non-empty (tun <= 15 chars)")
	}
	if timeout <= 0 {
		return config{}, errors.New("timeout must be positive")
	}
	return config{
		targetReal:    targetReal,
		targetVirtual: targetVirtual,
		clientIP:      clientIP,
		gatewayIP:     gatewayIP,
		lanIface:      lanIface,
		tunName:       tunName,
		timeout:       timeout,
	}, nil
}

func runSynthetic(ctx context.Context, cfg config, log *slog.Logger) error {
	dir, err := os.MkdirTemp("", "overlay-gateway-poc-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	netState, err := setupNetwork(ctx, cfg)
	if err != nil {
		return err
	}
	defer netState.close()
	fmt.Printf("TUN %s ready: %s -> %s (NAT %s via %s)\n",
		netState.ifName, cfg.targetVirtual, cfg.targetReal, cfg.gatewayIP, cfg.lanIface)
	hub := newPacketHub(netState.dev)

	relayNode, err := newNode(dir, "relay", []string{"/ip4/127.0.0.1/udp/0/quic-v1"}, false, log)
	if err != nil {
		return err
	}
	defer relayNode.Close()
	relaySvc, err := newRelayService(relayNode)
	if err != nil {
		return err
	}
	defer relaySvc.Close()
	relayInfo := peer.AddrInfo{ID: relayNode.Host.ID(), Addrs: relayNode.Host.Addrs()}

	gatewayNode, err := newNode(dir, "gateway", nil, true, log)
	if err != nil {
		return err
	}
	defer gatewayNode.Close()
	clientNode, err := newNode(dir, "client", nil, true, log)
	if err != nil {
		return err
	}
	defer clientNode.Close()

	if _, err := circuitclient.Reserve(ctx, gatewayNode.Host, relayInfo); err != nil {
		return fmt.Errorf("gateway reserve: %w", err)
	}
	gatewayNode.Host.SetStreamHandler(streamProto, func(stream network.Stream) {
		handleGatewayStream(stream, hub, cfg.timeout, staticClientPolicy{addr: cfg.clientIP})
	})

	circuit, err := circuitAddr(relayInfo, gatewayNode.Host.ID())
	if err != nil {
		return err
	}
	addr, err := ma.NewMultiaddr(circuit)
	if err != nil {
		return err
	}
	gatewayAddr, err := peer.AddrInfoFromP2pAddr(addr)
	if err != nil {
		return err
	}
	if err := clientNode.Host.Connect(ctx, *gatewayAddr); err != nil {
		return fmt.Errorf("client connect via relay: %w", err)
	}
	if err := assertRelayed(clientNode, gatewayNode.Host.ID()); err != nil {
		return err
	}

	fmt.Printf("client %s -> gateway %s via relay %s\n", cfg.clientIP, gatewayNode.Host.ID(), relayNode.Host.ID())
	start := time.Now()
	if err := runClient(ctx, clientNode, gatewayNode.Host.ID(), cfg); err != nil {
		dumpNft(ctx)
		if cfg.hold > 0 {
			dumpHostDiag(ctx, netState.ifName, cfg)
			fmt.Printf("holding %s for diagnostics\n", cfg.hold)
			time.Sleep(cfg.hold)
		}
		return err
	}
	proto := "ICMP+TCP"
	if cfg.udpReal.IsValid() {
		proto += "+UDP"
	}
	fmt.Printf("%s+ACL/spoof-drop via relay+TUN+NAT in %s\n", proto, time.Since(start).Round(time.Millisecond))
	dumpNft(ctx)
	return nil
}

func runGateway(ctx context.Context, cfg config, log *slog.Logger) error {
	dir, err := os.MkdirTemp("", "overlay-gateway-poc-gw-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	var gatewayListen []string
	if cfg.gatewayListen != "" {
		gatewayListen = []string{cfg.gatewayListen}
	}
	gatewayNode, err := newNode(dir, "gateway", gatewayListen, true, log)
	if err != nil {
		return err
	}
	defer gatewayNode.Close()

	var (
		relayFulls   []string
		healthRelays []relayEndpoint
	)
	if len(cfg.relayAddrs) > 0 {
		// External trelay instances: the gateway reserves a circuit on each;
		// the relay services themselves are separate processes registered with
		// tcenter. A failed relay is skipped as long as one remains usable.
		for _, relayAddr := range cfg.relayAddrs {
			relayInfo, err := parseRelayAddr(relayAddr)
			if err != nil {
				return err
			}
			healthRelays = append(healthRelays, relayEndpoint{full: relayAddr, info: relayInfo})
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = gatewayNode.Host.Connect(dialCtx, relayInfo)
			cancel()
			if err != nil {
				fmt.Printf("external relay %s unavailable: %v\n", relayAddr, err)
				continue
			}
			reserveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, err = circuitclient.Reserve(reserveCtx, gatewayNode.Host, relayInfo)
			cancel()
			if err != nil {
				fmt.Printf("external relay %s reserve failed: %v\n", relayAddr, err)
				continue
			}
			relayFulls = append(relayFulls, relayAddr)
			fmt.Printf("external relay %s reserved\n", relayAddr)
		}
		if len(relayFulls) == 0 {
			return errors.New("no external relay could be reserved")
		}
		if len(relayFulls) == 1 {
			fmt.Printf("using external relay %s\n", relayFulls[0])
		} else {
			fmt.Printf("using external relays: %s\n", strings.Join(relayFulls, ", "))
		}
	} else {
		relayNode, err := newNode(dir, "relay", []string{cfg.relayListen}, false, log)
		if err != nil {
			return err
		}
		defer relayNode.Close()
		relaySvc, err := newRelayService(relayNode)
		if err != nil {
			return err
		}
		defer relaySvc.Close()

		relayTransport, err := ma.NewMultiaddr(cfg.relayListen)
		if err != nil {
			return fmt.Errorf("relay-listen: %w", err)
		}
		relayInfo := peer.AddrInfo{ID: relayNode.Host.ID(), Addrs: []ma.Multiaddr{relayTransport}}
		if _, err := circuitclient.Reserve(ctx, gatewayNode.Host, relayInfo); err != nil {
			return fmt.Errorf("gateway reserve: %w", err)
		}
		relayFull := relayTransport.Encapsulate(ma.StringCast("/p2p/" + relayNode.Host.ID().String())).String()
		relayFulls = []string{relayFull}
	}
	if cfg.enrollToken != "" {
		networkUID, err := enrollGatewayWithCenter(ctx, cfg, gatewayNode, relayFulls, log)
		if err != nil {
			return err
		}
		if cfg.network != 0 && cfg.network != networkUID {
			return fmt.Errorf("enrolled network %d does not match -network %d", networkUID, cfg.network)
		}
		cfg.network = networkUID
		fmt.Printf("gateway enrolled with tcenter: network_uid=%d\n", networkUID)
	}

	var virtualPrefix netip.Prefix
	if cfg.centerState != "" {
		prefixes, err := registerGatewayWithCenter(ctx, cfg, gatewayNode, relayFulls)
		if err != nil {
			return err
		}
		realPrefix, err := netip.ParsePrefix(cfg.realPrefix)
		if err != nil {
			return fmt.Errorf("real-prefix: %w", err)
		}
		virtualPrefix, err = mappingFor(prefixes, realPrefix.Masked())
		if err != nil {
			return err
		}
		targetVirtual, err := mapRealAddr(cfg.targetReal, realPrefix.Masked(), virtualPrefix)
		if err != nil {
			return err
		}
		cfg.targetVirtual = targetVirtual
		fmt.Printf("gateway registered with center: network=%d real=%s virtual=%s target=%s\n",
			cfg.network, realPrefix.Masked(), virtualPrefix, targetVirtual)
	}

	netState, err := setupNetwork(ctx, cfg)
	if err != nil {
		return err
	}
	defer netState.close()
	fmt.Printf("gateway TUN %s ready: %s route %s, %s -> %s (NAT %s via %s)\n",
		netState.ifName, tunAddr, tunRoute, cfg.targetVirtual, cfg.targetReal, cfg.gatewayIP, cfg.lanIface)
	hub := newPacketHub(netState.dev)
	var policy clientPolicy
	if cfg.centerState != "" {
		synced := newSyncedClientPolicy()
		policy = synced
		go runGatewaySync(ctx, cfg, gatewayNode, synced)
	} else {
		policy = staticClientPolicy{addr: cfg.clientIP}
	}
	gatewayNode.Host.SetStreamHandler(streamProto, func(stream network.Stream) {
		handleGatewayStream(stream, hub, 0, policy) // long-lived overlay stream
	})

	circuits := make([]string, 0, len(relayFulls))
	for _, relayFull := range relayFulls {
		circuit, err := circuitForRelay(relayFull, gatewayNode.Host.ID())
		if err != nil {
			return err
		}
		circuits = append(circuits, circuit)
	}
	st := gatewayState{
		Relay:         relayFulls[0],
		Relays:        relayFulls,
		Circuit:       circuits[0],
		Circuits:      circuits,
		Gateway:       gatewayNode.Host.ID().String(),
		TargetVirtual: cfg.targetVirtual.String(),
		Network:       cfg.network,
	}
	if virtualPrefix.IsValid() {
		st.VirtualPrefix = virtualPrefix.String()
	}
	if err := writeJSONAtomic(cfg.stateFile, st); err != nil {
		return fmt.Errorf("write gateway state: %w", err)
	}
	fmt.Printf("gateway ready: relay=%s relays=%d gateway=%s circuit=%s target=%s\n",
		st.Relay, len(st.Relays), st.Gateway, st.Circuit, st.TargetVirtual)

	if len(healthRelays) > 0 {
		health := &relayHealth{
			cfg:        cfg,
			node:       gatewayNode,
			all:        healthRelays,
			active:     append([]string(nil), relayFulls...),
			registered: append([]string(nil), relayFulls...),
			base:       st,
		}
		go health.run(ctx)
	}

	<-ctx.Done()
	dumpNft(context.Background())
	fmt.Println("gateway stopping")
	return nil
}

func setupClientNetwork(ctx context.Context, cfg config, vip netip.Addr, routes []netip.Prefix) (*netState, error) {
	if len(routes) == 0 {
		return nil, errors.New("client routes are empty")
	}
	if out, err := exec.Command("ip", "link", "show", cfg.tunName).CombinedOutput(); err == nil {
		return nil, fmt.Errorf("client TUN %s already exists: %s", cfg.tunName, strings.TrimSpace(string(out)))
	}
	for _, route := range routes {
		if out, err := exec.Command("ip", "route", "show", route.String()).CombinedOutput(); err == nil && strings.TrimSpace(string(out)) != "" {
			return nil, fmt.Errorf("client route %s already exists: %s", route, strings.TrimSpace(string(out)))
		}
	}

	dev, err := createRawTUN(cfg.tunName)
	if err != nil {
		return nil, fmt.Errorf("create client TUN: %w", err)
	}
	ns := &netState{dev: dev, ifName: dev.ifName}
	success := false
	defer func() {
		if !success {
			ns.close()
		}
	}()

	if err := runCmd(ctx, "ip", "link", "set", "dev", ns.ifName, "up", "mtu", fmt.Sprint(cfg.mtu)); err != nil {
		return nil, err
	}
	addr := vip.String() + "/32"
	if err := runCmd(ctx, "ip", "addr", "replace", addr, "dev", ns.ifName); err != nil {
		return nil, err
	}
	ns.hasAddr = true
	ns.addr = addr
	for _, route := range routes {
		if err := runCmd(ctx, "ip", "route", "replace", route.String(), "dev", ns.ifName, "src", vip.String()); err != nil {
			return nil, err
		}
		ns.routes = append(ns.routes, route.String())
	}
	ns.hasRoute = true
	fmt.Printf("client TUN %s ready: %s route %v src %s\n", ns.ifName, addr, ns.routes, vip)
	success = true
	return ns, nil
}

func runClientAgent(ctx context.Context, cfg config, log *slog.Logger) error {
	dir, err := os.MkdirTemp("", "overlay-gateway-poc-client-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	gater := &relayOnlyGater{}
	clientNode, err := newNode(dir, "client", nil, true, log, gater)
	if err != nil {
		return err
	}
	defer clientNode.Close()

	// PoC test hook: SIGUSR2 pauses/resumes heartbeats so E2E can force lease
	// expiry without killing the data stream. Production agents never do this.
	var heartbeatPaused atomic.Bool
	pauseCh := make(chan os.Signal, 1)
	signal.Notify(pauseCh, syscall.SIGUSR2)
	defer signal.Stop(pauseCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-pauseCh:
				paused := !heartbeatPaused.Load()
				heartbeatPaused.Store(paused)
				fmt.Printf("client heartbeat paused=%v\n", paused)
			}
		}
	}()

	var (
		vip          netip.Addr
		routes       []netip.Prefix
		candidates   []relayCandidate
		gatewayID    peer.ID
		readyState   any
		gatewayLabel string
		relayLabel   string
	)
	if cfg.centerState != "" {
		var centerAuth *clientCenterAuth
		if cfg.enrollUser != "" {
			auth, enrolled, err := enrollClient(ctx, cfg, clientNode)
			if err != nil {
				return err
			}
			centerAuth = auth
			if cfg.network == 0 && len(cfg.networks) == 0 {
				for _, network := range enrolled.GetNetworks() {
					cfg.networks = append(cfg.networks, network.GetUid())
				}
				if len(cfg.networks) == 0 {
					return errors.New("client enrollment returned no networks")
				}
			}
			fmt.Printf("client enrolled: device_id=%d networks=%v\n",
				centerAuth.credential.GetDeviceId(), cfg.networks)
		}
		joined, err := joinCenter(ctx, cfg, clientNode, centerAuth)
		if err != nil {
			return err
		}
		vip, err = netip.ParseAddr(joined.GetVirtualIp())
		if err != nil || !vip.Is4() {
			return fmt.Errorf("center virtual_ip %q: %w", joined.GetVirtualIp(), err)
		}
		if len(joined.GetRoutes()) == 0 {
			return errors.New("center returned no overlay routes")
		}
		var endpoint *tpproto.OverlayGatewayEndpoint
		var routeStrings []string
		for _, route := range joined.GetRoutes() {
			prefix, err := netip.ParsePrefix(route.GetVirtualPrefix())
			if err != nil {
				return fmt.Errorf("center route %q: %w", route.GetVirtualPrefix(), err)
			}
			routes = append(routes, prefix.Masked())
			routeStrings = append(routeStrings, prefix.Masked().String())
			if endpoint == nil && len(route.GetCandidates()) > 0 {
				endpoint = route.GetCandidates()[0]
			}
		}
		if endpoint == nil {
			return errors.New("center returned no gateway endpoint")
		}
		candidates, err = relayCandidates(endpoint)
		if err != nil {
			return err
		}
		gatewayID = peer.ID(endpoint.GetPeerId())
		gater.SetGateway(gatewayID)
		candidates = orderRelayCandidates(ctx, clientNode, candidates)
		gatewayLabel = gatewayID.String()
		relayLabel = strings.Join(endpoint.GetRelayAddrs(), ",")
		readyState = clientState{
			VirtualIP:  vip.String(),
			PeerID:     clientNode.Host.ID().String(),
			Routes:     routeStrings,
			Gateway:    gatewayLabel,
			RelayAddrs: endpoint.GetRelayAddrs(),
		}
		fmt.Printf("client joined center: vip=%s routes=%v gateway=%s relays=%d\n",
			vip, routeStrings, gatewayLabel, len(candidates))
		stopHeartbeat := startClientHeartbeat(ctx, cfg, clientNode, joined, gatewayID, relayLabel, &heartbeatPaused, centerAuth)
		defer stopHeartbeat()
	} else {
		st, err := waitGatewayState(ctx, cfg.stateFile)
		if err != nil {
			return err
		}
		candidate, err := candidateFromCircuit(st.Circuit, st.Relay)
		if err != nil {
			return err
		}
		candidates = []relayCandidate{candidate}
		gatewayID = candidate.gateway.ID
		gater.SetGateway(gatewayID)
		vip = cfg.clientIP
		routes = []netip.Prefix{netip.MustParsePrefix(clientRoute)}
		gatewayLabel = st.Gateway
		relayLabel = st.Relay
		readyState = st
	}

	netState, err := setupClientNetwork(ctx, cfg, vip, routes)
	if err != nil {
		return err
	}
	defer netState.close()

	pump := &clientPump{dev: netState.dev}
	go pump.runTUN()

	reconnectCh := make(chan os.Signal, 1)
	signal.Notify(reconnectCh, syscall.SIGUSR1)
	defer signal.Stop(reconnectCh)

	readyWritten := false
	attempts := 0
	streamNo := 0
	candidateIdx := 0
	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			pump.logStats("client stopped")
			return nil
		}
		attempts++
		stream, used, usedIdx, err := connectFirstCandidate(ctx, clientNode, candidates, candidateIdx)
		if err != nil {
			fmt.Printf("client connect attempt #%d failed: %v\n", attempts, err)
			if !sleepContext(ctx, backoff) {
				pump.logStats("client stopped")
				return nil
			}
			continue
		}
		candidateIdx = usedIdx
		streamNo++
		pump.setStream(stream)
		if !readyWritten {
			if err := writeJSONAtomic(cfg.readyFile, readyState); err != nil {
				pump.clearStream(stream)
				_ = stream.Close()
				return fmt.Errorf("write ready file: %w", err)
			}
			readyWritten = true
		}
		fmt.Printf("client stream ready #%d: gateway %s via relay %s\n", streamNo, gatewayLabel, used.relay)

		rotate := false
		errCh := make(chan error, 1)
		go func() { errCh <- pump.readStream(stream) }()
		select {
		case <-ctx.Done():
			pump.clearStream(stream)
			_ = stream.Close()
			pump.logStats("client stopped")
			return nil
		case <-reconnectCh:
			fmt.Println("client reconnect requested")
			pump.clearStream(stream)
			_ = stream.Close()
		case err := <-errCh:
			fmt.Printf("client stream #%d closed: %v\n", streamNo, err)
			pump.clearStream(stream)
			rotate = true
		}
		_ = stream.Close()
		if rotate && len(candidates) > 1 {
			candidateIdx = (usedIdx + 1) % len(candidates)
			fmt.Printf("client failover: next relay candidate %s\n", candidates[candidateIdx].relay)
		}
		pump.stats.reconnects.Add(1)
		pump.logStats("client stats")
		if !sleepContext(ctx, backoff) {
			pump.logStats("client stopped")
			return nil
		}
	}
}

type multiClientRoute struct {
	prefix netip.Prefix
	stream network.Stream
}

type multiClientPump struct {
	dev    *rawTun
	mu     sync.Mutex
	routes []multiClientRoute
}

func (m *multiClientPump) setStream(prefix netip.Prefix, stream network.Stream) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.routes {
		if m.routes[i].prefix == prefix {
			m.routes[i].stream = stream
			return
		}
	}
	m.routes = append(m.routes, multiClientRoute{prefix: prefix, stream: stream})
}

func (m *multiClientPump) streamFor(dst netip.Addr) network.Stream {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, route := range m.routes {
		if route.prefix.Contains(dst) {
			return route.stream
		}
	}
	return nil
}

func (m *multiClientPump) runTUN() error {
	buf := make([]byte, 65535)
	for {
		n, err := m.dev.Read(buf)
		if err != nil {
			return fmt.Errorf("multi-client TUN read: %w", err)
		}
		pkt := buf[:n]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		dst := netip.AddrFrom4([4]byte(pkt[16:20]))
		stream := m.streamFor(dst)
		if stream == nil {
			fmt.Printf("multi-client drop: no route for %s\n", dst)
			continue
		}
		fmt.Printf("multi-client TUN -> relay: %dB %s\n", len(pkt), packetSummary(pkt))
		if err := writeFrame(stream, pkt); err != nil {
			return fmt.Errorf("multi-client stream write for %s: %w", dst, err)
		}
	}
}

func (m *multiClientPump) readStream(prefix netip.Prefix, stream network.Stream) error {
	for {
		pkt, err := readFrame(stream)
		if err != nil {
			return fmt.Errorf("multi-client stream %s read: %w", prefix, err)
		}
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		fmt.Printf("multi-client relay -> TUN [%s]: %dB %s\n", prefix, len(pkt), packetSummary(pkt))
		n, err := m.dev.Write(pkt)
		if err != nil {
			return fmt.Errorf("multi-client TUN write: %w", err)
		}
		if n != len(pkt) {
			return fmt.Errorf("multi-client short TUN write: %d/%d", n, len(pkt))
		}
	}
}

type plannedRoute struct {
	prefix   netip.Prefix
	endpoint *tpproto.OverlayGatewayEndpoint
}

func runMultiClientAgent(ctx context.Context, cfg config, log *slog.Logger) error {
	dir, err := os.MkdirTemp("", "overlay-gateway-poc-multi-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	gater := &relayOnlyGater{}
	clientNode, err := newNode(dir, "client", nil, true, log, gater)
	if err != nil {
		return err
	}
	defer clientNode.Close()

	var centerAuth *clientCenterAuth
	if cfg.enrollUser != "" {
		auth, enrolled, err := enrollClient(ctx, cfg, clientNode)
		if err != nil {
			return err
		}
		centerAuth = auth
		if cfg.network == 0 && len(cfg.networks) == 0 {
			for _, network := range enrolled.GetNetworks() {
				cfg.networks = append(cfg.networks, network.GetUid())
			}
			if len(cfg.networks) == 0 {
				return errors.New("client enrollment returned no networks")
			}
		}
		fmt.Printf("multi-client enrolled: device_id=%d networks=%v\n",
			centerAuth.credential.GetDeviceId(), cfg.networks)
	}
	joined, err := joinCenter(ctx, cfg, clientNode, centerAuth)
	if err != nil {
		return err
	}
	vip, err := netip.ParseAddr(joined.GetVirtualIp())
	if err != nil || !vip.Is4() {
		return fmt.Errorf("center virtual_ip %q: %w", joined.GetVirtualIp(), err)
	}
	if len(joined.GetRoutes()) == 0 {
		return errors.New("center returned no overlay routes")
	}
	var (
		planned     []plannedRoute
		prefixes    []netip.Prefix
		readyRoutes []string
	)
	for _, route := range joined.GetRoutes() {
		prefix, err := netip.ParsePrefix(route.GetVirtualPrefix())
		if err != nil {
			return fmt.Errorf("center route %q: %w", route.GetVirtualPrefix(), err)
		}
		if len(route.GetCandidates()) == 0 {
			return fmt.Errorf("center route %s has no gateway candidate", prefix)
		}
		prefixes = append(prefixes, prefix.Masked())
		readyRoutes = append(readyRoutes, prefix.Masked().String())
		planned = append(planned, plannedRoute{prefix: prefix.Masked(), endpoint: route.GetCandidates()[0]})
	}
	gatewayIDs := make([]peer.ID, 0, len(planned))
	for _, route := range planned {
		gatewayIDs = append(gatewayIDs, peer.ID(route.endpoint.GetPeerId()))
	}
	gater.SetGateways(gatewayIDs)
	stopHeartbeat := startClientHeartbeat(ctx, cfg, clientNode, joined,
		peer.ID(planned[0].endpoint.GetPeerId()),
		strings.Join(planned[0].endpoint.GetRelayAddrs(), ","), nil, centerAuth)
	defer stopHeartbeat()

	netState, err := setupClientNetwork(ctx, cfg, vip, prefixes)
	if err != nil {
		return err
	}
	defer netState.close()

	pump := &multiClientPump{dev: netState.dev}
	var streams []network.Stream
	defer func() {
		for _, stream := range streams {
			_ = stream.Close()
		}
	}()
	var gatewayLabels []string
	var firstRelay []string
	errCh := make(chan error, len(planned))
	for routeIdx, route := range planned {
		candidates, err := relayCandidates(route.endpoint)
		if err != nil {
			return fmt.Errorf("route %s: %w", route.prefix, err)
		}
		candidates = orderRelayCandidates(ctx, clientNode, candidates)
		stream, used, _, err := connectFirstCandidate(ctx, clientNode, candidates, routeIdx)
		if err != nil {
			return fmt.Errorf("route %s: %w", route.prefix, err)
		}
		streams = append(streams, stream)
		pump.setStream(route.prefix, stream)
		label := peer.ID(route.endpoint.GetPeerId()).String()
		gatewayLabels = append(gatewayLabels, label)
		if firstRelay == nil {
			firstRelay = append([]string(nil), route.endpoint.GetRelayAddrs()...)
		}
		fmt.Printf("multi-client route ready: %s -> gateway %s via relay %s\n",
			route.prefix, label, used.relay)
		go func(prefix netip.Prefix, stream network.Stream) {
			if err := pump.readStream(prefix, stream); err != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}(route.prefix, stream)
	}
	tunErr := make(chan error, 1)
	go func() { tunErr <- pump.runTUN() }()

	ready := clientState{
		VirtualIP:  vip.String(),
		PeerID:     clientNode.Host.ID().String(),
		Routes:     readyRoutes,
		Gateway:    gatewayLabels[0],
		RelayAddrs: firstRelay,
	}
	if err := writeJSONAtomic(cfg.readyFile, ready); err != nil {
		return fmt.Errorf("write ready file: %w", err)
	}
	fmt.Printf("multi-client ready: vip=%s routes=%v gateways=%v\n", vip, readyRoutes, gatewayLabels)

	select {
	case <-ctx.Done():
		fmt.Println("multi-client stopping")
		return nil
	case err := <-errCh:
		return err
	case err := <-tunErr:
		return err
	}
}

const connectAttemptTimeout = 8 * time.Second

type relayCandidate struct {
	relay     string
	relayInfo peer.AddrInfo
	gateway   peer.AddrInfo
}

func relayCandidates(endpoint *tpproto.OverlayGatewayEndpoint) ([]relayCandidate, error) {
	if endpoint == nil || len(endpoint.GetPeerId()) == 0 {
		return nil, errors.New("gateway endpoint has no peer id")
	}
	if len(endpoint.GetRelayAddrs()) == 0 {
		return nil, errors.New("gateway endpoint has no relay addresses")
	}
	gateway := peer.ID(endpoint.GetPeerId())
	out := make([]relayCandidate, 0, len(endpoint.GetRelayAddrs()))
	for _, relayAddr := range endpoint.GetRelayAddrs() {
		candidate, err := candidateFromRelay(relayAddr, gateway)
		if err != nil {
			return nil, err
		}
		out = append(out, candidate)
	}
	return out, nil
}

func candidateFromRelay(relayAddr string, gateway peer.ID) (relayCandidate, error) {
	relay, err := ma.NewMultiaddr(relayAddr)
	if err != nil {
		return relayCandidate{}, fmt.Errorf("relay addr %q: %w", relayAddr, err)
	}
	if _, err := relay.ValueForProtocol(ma.P_P2P); err != nil {
		return relayCandidate{}, fmt.Errorf("relay addr %q must include /p2p/<relay-peer>", relayAddr)
	}
	relayInfo, err := peer.AddrInfoFromP2pAddr(relay)
	if err != nil {
		return relayCandidate{}, fmt.Errorf("relay addr %q: %w", relayAddr, err)
	}
	circuit, err := circuitForRelay(relayAddr, gateway)
	if err != nil {
		return relayCandidate{}, err
	}
	candidate, err := candidateFromCircuit(circuit, relayAddr)
	if err != nil {
		return relayCandidate{}, err
	}
	candidate.relayInfo = *relayInfo
	return candidate, nil
}

func candidateFromCircuit(circuit, relayAddr string) (relayCandidate, error) {
	circuitMA, err := ma.NewMultiaddr(circuit)
	if err != nil {
		return relayCandidate{}, fmt.Errorf("gateway circuit %q: %w", circuit, err)
	}
	gateway, err := peer.AddrInfoFromP2pAddr(circuitMA)
	if err != nil {
		return relayCandidate{}, fmt.Errorf("gateway circuit %q: %w", circuit, err)
	}
	return relayCandidate{relay: relayAddr, gateway: *gateway}, nil
}

type relayProbe struct {
	idx int
	rtt time.Duration
	ok  bool
}

// orderRelayCandidates measures relay RTTs and puts failover candidates in
// nearest-first order. Probe failures are kept last in their original order.
func orderRelayCandidates(ctx context.Context, node *p2p.Node, candidates []relayCandidate) []relayCandidate {
	if len(candidates) < 2 {
		return candidates
	}
	results := make(chan relayProbe, len(candidates))
	for i, candidate := range candidates {
		if len(candidate.relayInfo.Addrs) == 0 {
			results <- relayProbe{idx: i}
			continue
		}
		go func(idx int, candidate relayCandidate) {
			probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := node.Host.Connect(probeCtx, candidate.relayInfo); err != nil {
				results <- relayProbe{idx: idx}
				return
			}
			select {
			case result := <-node.Ping.Ping(probeCtx, candidate.relayInfo.ID):
				results <- relayProbe{idx: idx, rtt: result.RTT, ok: result.Error == nil}
			case <-probeCtx.Done():
				results <- relayProbe{idx: idx}
			}
		}(i, candidate)
	}
	probes := make([]relayProbe, len(candidates))
	for range candidates {
		result := <-results
		probes[result.idx] = result
	}
	sort.SliceStable(probes, func(i, j int) bool {
		if probes[i].ok != probes[j].ok {
			return probes[i].ok
		}
		if probes[i].ok && probes[i].rtt != probes[j].rtt {
			return probes[i].rtt < probes[j].rtt
		}
		return probes[i].idx < probes[j].idx
	})
	parts := make([]string, 0, len(probes))
	out := make([]relayCandidate, 0, len(candidates))
	for _, probe := range probes {
		out = append(out, candidates[probe.idx])
		parts = append(parts, fmt.Sprintf("%s(rtt=%s,ok=%t)", candidates[probe.idx].relay, probe.rtt, probe.ok))
	}
	fmt.Printf("client relay probe: %s\n", strings.Join(parts, ", "))
	return out
}

func connectOverlayStream(ctx context.Context, node *p2p.Node, gateway peer.AddrInfo) (network.Stream, error) {
	if err := node.Host.Connect(ctx, gateway); err != nil {
		return nil, fmt.Errorf("connect via relay: %w", err)
	}
	if err := assertRelayed(node, gateway.ID); err != nil {
		return nil, err
	}
	stream, err := node.Host.NewStream(ctx, gateway.ID, streamProto)
	if err != nil {
		return nil, fmt.Errorf("open overlay stream: %w", err)
	}
	return stream, nil
}

// connectFirstCandidate tries relay candidates in order starting at start and
// returns the stream plus the candidate index that succeeded.
func connectFirstCandidate(ctx context.Context, node *p2p.Node, candidates []relayCandidate, start int) (network.Stream, relayCandidate, int, error) {
	if len(candidates) == 0 {
		return nil, relayCandidate{}, 0, errors.New("no relay candidates")
	}
	var lastErr error
	for i := 0; i < len(candidates); i++ {
		if err := ctx.Err(); err != nil {
			return nil, relayCandidate{}, 0, err
		}
		idx := (start + i) % len(candidates)
		candidate := candidates[idx]
		attemptCtx, cancel := context.WithTimeout(ctx, connectAttemptTimeout)
		stream, err := connectOverlayStream(attemptCtx, node, candidate.gateway)
		cancel()
		if err == nil {
			return stream, candidate, idx, nil
		}
		fmt.Printf("client relay %s failed: %v\n", candidate.relay, err)
		lastErr = err
	}
	return nil, relayCandidate{}, 0, fmt.Errorf("all %d relay candidates failed: %w", len(candidates), lastErr)
}

type clientStats struct {
	tunPackets    atomic.Uint64
	streamPackets atomic.Uint64
	drops         atomic.Uint64
	reconnects    atomic.Uint64
}

type clientPump struct {
	dev    *rawTun
	mu     sync.Mutex
	stream network.Stream
	stats  clientStats
}

func (p *clientPump) setStream(stream network.Stream) {
	p.mu.Lock()
	p.stream = stream
	p.mu.Unlock()
}

func (p *clientPump) clearStream(stream network.Stream) {
	p.mu.Lock()
	if p.stream == stream {
		p.stream = nil
	}
	p.mu.Unlock()
}

func (p *clientPump) currentStream() network.Stream {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stream
}

// runTUN is the single TUN reader for the client lifetime. It survives stream
// reconnects; packets that arrive while no stream is active are dropped.
func (p *clientPump) runTUN() {
	buf := make([]byte, 65535)
	for {
		n, err := p.dev.Read(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		p.stats.tunPackets.Add(1)
		stream := p.currentStream()
		if stream == nil {
			p.stats.drops.Add(1)
			continue
		}
		fmt.Printf("client TUN -> relay: %dB %s\n", len(pkt), packetSummary(pkt))
		if err := writeFrame(stream, pkt); err != nil {
			p.stats.drops.Add(1)
			p.clearStream(stream)
			_ = stream.Close()
		}
	}
}

func (p *clientPump) readStream(stream network.Stream) error {
	for {
		pkt, err := readFrame(stream)
		if err != nil {
			return fmt.Errorf("client stream read: %w", err)
		}
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		p.stats.streamPackets.Add(1)
		fmt.Printf("relay -> client TUN: %dB %s\n", len(pkt), packetSummary(pkt))
		n, err := p.dev.Write(pkt)
		if err != nil {
			return fmt.Errorf("client TUN write: %w", err)
		}
		if n != len(pkt) {
			return fmt.Errorf("client short TUN write: %d/%d", n, len(pkt))
		}
	}
}

func (p *clientPump) logStats(prefix string) {
	fmt.Printf("%s: tun=%d stream=%d drops=%d reconnects=%d\n", prefix,
		p.stats.tunPackets.Load(), p.stats.streamPackets.Load(),
		p.stats.drops.Load(), p.stats.reconnects.Load())
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func waitGatewayState(ctx context.Context, path string) (gatewayState, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if b, err := os.ReadFile(path); err == nil {
			var st gatewayState
			if err := json.Unmarshal(b, &st); err == nil && st.Circuit != "" && st.Gateway != "" {
				return st, nil
			}
		}
		select {
		case <-ctx.Done():
			return gatewayState{}, fmt.Errorf("wait gateway state %s: %w", path, ctx.Err())
		case <-ticker.C:
		}
	}
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readCenterState(path string) (centerState, error) {
	var state centerState
	b, err := os.ReadFile(path)
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(b, &state); err != nil {
		return state, err
	}
	if state.PeerID == "" || len(state.Addrs) == 0 {
		return state, errors.New("center state has no peer_id/addrs")
	}
	return state, nil
}

func dialCenter(ctx context.Context, node *p2p.Node, state centerState) (peer.ID, error) {
	id, err := peer.Decode(state.PeerID)
	if err != nil {
		return "", fmt.Errorf("center peer_id %q: %w", state.PeerID, err)
	}
	addrs := make([]ma.Multiaddr, 0, len(state.Addrs))
	for _, value := range state.Addrs {
		addr, err := ma.NewMultiaddr(value)
		if err != nil {
			return "", fmt.Errorf("center addr %q: %w", value, err)
		}
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		return "", errors.New("center has no usable addresses")
	}
	if err := node.Host.Connect(ctx, peer.AddrInfo{ID: id, Addrs: addrs}); err != nil {
		return "", fmt.Errorf("connect center: %w", err)
	}
	return id, nil
}

func callCenter(ctx context.Context, node *p2p.Node, state centerState, req *tpproto.OverlayRequest) (*tpproto.OverlayResponse, error) {
	id, err := dialCenter(ctx, node, state)
	if err != nil {
		return nil, err
	}
	stream, err := node.Host.NewStream(ctx, id, tpproto.OverlayID)
	if err != nil {
		return nil, fmt.Errorf("open center stream: %w", err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tpproto.WriteMsg(stream, req); err != nil {
		return nil, fmt.Errorf("write center request: %w", err)
	}
	var resp tpproto.OverlayResponse
	if err := tpproto.ReadMsg(stream, &resp); err != nil {
		return nil, fmt.Errorf("read center response: %w", err)
	}
	return &resp, nil
}

// clientCenterAuth signs overlay requests with the enrolled device key. The
// audience is the center's libp2p peer id, matching clientapi.AuthenticateDevice.
type clientCenterAuth struct {
	privateKey crypto.PrivKey
	credential *tpproto.DeviceCredential
	centerPeer peer.ID
}

func (a *clientCenterAuth) auth(action devicecred.Action) (*tpproto.DeviceAuth, error) {
	timestamp := time.Now().Unix()
	sig, err := devicecred.SignAuth(a.privateKey, a.credential, action, a.centerPeer.String(), timestamp)
	if err != nil {
		return nil, err
	}
	cred, err := devicecred.Encode(a.credential)
	if err != nil {
		return nil, err
	}
	return &tpproto.DeviceAuth{Credential: cred, Timestamp: timestamp, Signature: sig}, nil
}

func enrollClient(ctx context.Context, cfg config, node *p2p.Node) (*clientCenterAuth, *tpproto.EnrollResponse, error) {
	state, err := readCenterState(cfg.centerState)
	if err != nil {
		return nil, nil, err
	}
	centerID, err := dialCenter(ctx, node, state)
	if err != nil {
		return nil, nil, err
	}
	priv := node.Host.Peerstore().PrivKey(node.Host.ID())
	if priv == nil {
		return nil, nil, errors.New("client identity key is unavailable")
	}
	pubBytes, err := crypto.MarshalPublicKey(priv.GetPublic())
	if err != nil {
		return nil, nil, fmt.Errorf("marshal device public key: %w", err)
	}
	stream, err := node.Host.NewStream(ctx, centerID, protocol.ID(tpproto.ClientID))
	if err != nil {
		return nil, nil, fmt.Errorf("open client enroll stream: %w", err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	req := &tpproto.ClientRequest{Kind: &tpproto.ClientRequest_Enroll{Enroll: &tpproto.EnrollRequest{
		Username:        cfg.enrollUser,
		Password:        cfg.enrollPassword,
		DeviceName:      cfg.enrollDevice,
		Platform:        "linux",
		PeerId:          []byte(node.Host.ID()),
		DevicePublicKey: pubBytes,
	}}}
	if err := tpproto.WriteMsg(stream, req); err != nil {
		return nil, nil, fmt.Errorf("write enroll request: %w", err)
	}
	var resp tpproto.ClientResponse
	if err := tpproto.ReadMsg(stream, &resp); err != nil {
		return nil, nil, fmt.Errorf("read enroll response: %w", err)
	}
	if centerErr := resp.GetError(); centerErr != nil {
		return nil, nil, fmt.Errorf("center enroll: %s (%s)", centerErr.GetMessage(), centerErr.GetCode())
	}
	enrolled := resp.GetEnroll()
	if enrolled == nil || enrolled.GetCredential() == nil {
		return nil, nil, errors.New("center returned no enrollment credential")
	}
	return &clientCenterAuth{
		privateKey: priv,
		credential: enrolled.GetCredential(),
		centerPeer: centerID,
	}, enrolled, nil
}

// enrollGatewayWithCenter registers this gateway's libp2p peer as a tcenter
// Node so the overlay gateway auth accepts its gateway_register/sync calls.
func enrollGatewayWithCenter(ctx context.Context, cfg config, node *p2p.Node, relayFulls []string, log *slog.Logger) (uint64, error) {
	state, err := readCenterState(cfg.centerState)
	if err != nil {
		return 0, err
	}
	endpoints := make([]string, 0, len(state.Addrs))
	for _, addr := range state.Addrs {
		endpoints = append(endpoints, addr+"/p2p/"+state.PeerID)
	}
	client, err := regclient.New(node.Host, endpoints, 30*time.Second, log)
	if err != nil {
		return 0, fmt.Errorf("registry client: %w", err)
	}
	resp, err := client.Register(ctx, regclient.Params{
		EnrollToken: cfg.enrollToken,
		EgressCIDRs: []string{cfg.realPrefix},
		RelayAddrs:  relayFulls,
		Version:     "overlay-poc",
	})
	if err != nil {
		return 0, fmt.Errorf("tcenter gateway enroll: %w", err)
	}
	if resp.GetNetworkUid() == 0 {
		return 0, errors.New("tcenter gateway enroll returned no network uid")
	}
	return resp.GetNetworkUid(), nil
}

func registerGatewayWithCenter(ctx context.Context, cfg config, gatewayNode *p2p.Node, relayFulls []string) ([]*tpproto.OverlayPrefixMapping, error) {
	state, err := readCenterState(cfg.centerState)
	if err != nil {
		return nil, err
	}
	resp, err := callCenter(ctx, gatewayNode, state, &tpproto.OverlayRequest{
		Kind: &tpproto.OverlayRequest_GatewayRegister{GatewayRegister: &tpproto.OverlayGatewayRegisterRequest{
			PeerId:             []byte(gatewayNode.Host.ID()),
			NetworkUid:         cfg.network,
			Region:             cfg.region,
			RelayAddrs:         relayFulls,
			RealPrefixes:       []string{cfg.realPrefix},
			OverlayEnabled:     true,
			ForwardMode:        "nat",
			AllowedRealTargets: []string{cfg.targetReal.String()},
		}},
	})
	if err != nil {
		return nil, err
	}
	if centerErr := resp.GetError(); centerErr != nil {
		return nil, fmt.Errorf("center gateway register: %s (%s)", centerErr.Message, centerErr.Code)
	}
	registered := resp.GetGatewayRegister()
	if registered == nil {
		return nil, errors.New("center returned no gateway registration")
	}
	return registered.Prefixes, nil
}

func joinCenter(ctx context.Context, cfg config, clientNode *p2p.Node, auth *clientCenterAuth) (*tpproto.OverlayJoinResponse, error) {
	state, err := readCenterState(cfg.centerState)
	if err != nil {
		return nil, err
	}
	networks := append([]uint64(nil), cfg.networks...)
	if len(networks) == 0 && cfg.network != 0 {
		networks = []uint64{cfg.network}
	}
	join := &tpproto.OverlayJoinRequest{
		Networks:   networks,
		Platform:   "linux",
		AppVersion: "overlay-poc",
	}
	if auth != nil {
		deviceAuth, err := auth.auth(devicecred.ActionOverlayJoin)
		if err != nil {
			return nil, fmt.Errorf("sign overlay join: %w", err)
		}
		join.Auth = deviceAuth
	}
	resp, err := callCenter(ctx, clientNode, state, &tpproto.OverlayRequest{
		Kind: &tpproto.OverlayRequest_Join{Join: join},
	})
	if err != nil {
		return nil, err
	}
	if centerErr := resp.GetError(); centerErr != nil {
		return nil, fmt.Errorf("center join: %s (%s)", centerErr.Message, centerErr.Code)
	}
	joined := resp.GetJoin()
	if joined == nil {
		return nil, errors.New("center returned no join response")
	}
	return joined, nil
}

// startClientHeartbeat renews the center lease until the returned stop func is
// called. The center revokes/expires the binding if heartbeats stop.
func startClientHeartbeat(ctx context.Context, cfg config, node *p2p.Node, joined *tpproto.OverlayJoinResponse, gateway peer.ID, relay string, pause *atomic.Bool, auth *clientCenterAuth) func() {
	hbCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runClientHeartbeat(hbCtx, cfg, node, joined, gateway, relay, pause, auth)
	}()
	return func() {
		cancel()
		<-done
	}
}

func runClientHeartbeat(ctx context.Context, cfg config, node *p2p.Node, joined *tpproto.OverlayJoinResponse, gateway peer.ID, relay string, pause *atomic.Bool, auth *clientCenterAuth) {
	state, err := readCenterState(cfg.centerState)
	if err != nil {
		fmt.Printf("client heartbeat disabled: %v\n", err)
		return
	}
	interval := heartbeatInterval(joined.GetRenewIntervalSec())
	revision := joined.GetPolicyRevision()
	logged := false
	failing := false
	for {
		if pause != nil && pause.Load() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
			continue
		}
		heartbeat := &tpproto.OverlayHeartbeatRequest{
			PolicyRevision: revision,
			GatewayPeerId:  []byte(gateway),
			Relay:          relay,
		}
		if auth != nil {
			deviceAuth, err := auth.auth(devicecred.ActionOverlayHeartbeat)
			if err != nil {
				failing = true
				fmt.Printf("client heartbeat sign: %v\n", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(interval):
				}
				continue
			}
			heartbeat.Auth = deviceAuth
		}
		hbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		resp, err := callCenter(hbCtx, node, state, &tpproto.OverlayRequest{
			Kind: &tpproto.OverlayRequest_Heartbeat{Heartbeat: heartbeat},
		})
		cancel()
		switch {
		case err != nil:
			failing = true
			fmt.Printf("client heartbeat failed: %v\n", err)
		case resp.GetError() != nil:
			failing = true
			centerErr := resp.GetError()
			if centerErr.GetCode() == tpproto.OverlayError_CODE_LEASE_EXPIRED {
				rejoined, err := rejoinCenter(ctx, cfg, node, auth)
				switch {
				case err != nil:
					fmt.Printf("client re-join failed: %v\n", err)
				case !sameJoinSnapshot(joined, rejoined):
					fmt.Println("client re-join changed VIP/routes/gateway; agent restart required")
					return
				default:
					joined = rejoined
					revision = rejoined.GetPolicyRevision()
					if renew := rejoined.GetRenewIntervalSec(); renew > 0 {
						interval = heartbeatInterval(renew)
					}
					logged = true
					fmt.Printf("client re-joined: vip=%s revision=%d\n", rejoined.GetVirtualIp(), revision)
				}
			} else {
				fmt.Printf("client heartbeat rejected: %s (%s)\n", centerErr.GetMessage(), centerErr.GetCode())
			}
		case resp.GetHeartbeat() == nil:
			failing = true
			fmt.Println("client heartbeat: empty response")
		default:
			hb := resp.GetHeartbeat()
			revision = hb.GetPolicyRevision()
			if renew := hb.GetRenewIntervalSec(); renew > 0 {
				interval = heartbeatInterval(renew)
			}
			if failing {
				fmt.Printf("client heartbeat recovered: revision=%d\n", revision)
				failing = false
			}
			if !logged {
				fmt.Printf("client heartbeat ok: revision=%d interval=%s\n", revision, interval)
				logged = true
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func rejoinCenter(ctx context.Context, cfg config, node *p2p.Node, auth *clientCenterAuth) (*tpproto.OverlayJoinResponse, error) {
	joinCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return joinCenter(joinCtx, cfg, node, auth)
}

func heartbeatInterval(seconds uint32) time.Duration {
	if seconds == 0 {
		seconds = 30
	}
	interval := time.Duration(seconds) * time.Second / 2
	if interval < 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	return interval
}

func mapRealAddr(real netip.Addr, realPrefix, virtualPrefix netip.Prefix) (netip.Addr, error) {
	if !realPrefix.Contains(real) {
		return netip.Addr{}, fmt.Errorf("address %s is outside %s", real, realPrefix)
	}
	if realPrefix.Bits() != virtualPrefix.Bits() {
		return netip.Addr{}, fmt.Errorf("prefix masks differ: %s / %s", realPrefix, virtualPrefix)
	}
	hostBits := 32 - realPrefix.Bits()
	mask := uint32((uint64(1) << hostBits) - 1)
	realBytes := real.As4()
	virtualBytes := virtualPrefix.Addr().As4()
	r := binary.BigEndian.Uint32(realBytes[:])
	v := binary.BigEndian.Uint32(virtualBytes[:])
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], (v&^mask)|(r&mask))
	return netip.AddrFrom4(out), nil
}

func mappingFor(prefixes []*tpproto.OverlayPrefixMapping, realPrefix netip.Prefix) (netip.Prefix, error) {
	for _, mapping := range prefixes {
		real, err := netip.ParsePrefix(mapping.GetRealPrefix())
		if err != nil {
			continue
		}
		if real.Masked() != realPrefix.Masked() {
			continue
		}
		virtual, err := netip.ParsePrefix(mapping.GetVirtualPrefix())
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("center virtual prefix %q: %w", mapping.GetVirtualPrefix(), err)
		}
		return virtual.Masked(), nil
	}
	return netip.Prefix{}, fmt.Errorf("center returned no mapping for %s", realPrefix)
}

func dedupeStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func parseNetworkList(value string) ([]uint64, error) {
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
		return nil, errors.New("network list is empty")
	}
	return out, nil
}

func newNode(dir, name string, listenAddrs []string, enableRelay bool, log *slog.Logger, gaters ...connmgr.ConnectionGater) (*p2p.Node, error) {
	opts := p2p.Options{
		IdentityKeyPath:      filepath.Join(dir, name+".key"),
		EnableRelayTransport: enableRelay,
		Logger:               log,
	}
	if len(listenAddrs) > 0 {
		opts.ListenAddrs = listenAddrs
	}
	if len(gaters) > 0 {
		opts.ConnectionGater = gaters[0]
	}
	return p2p.New(opts)
}

// relayOnlyGater prevents the client from dialing its overlay gateway
// directly, so v1 client traffic stays on the relay path even when the
// gateway's libp2p listener happens to be reachable.
type relayOnlyGater struct {
	gateways atomic.Value // map[string]struct{}
}

func (g *relayOnlyGater) SetGateways(ids []peer.ID) {
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		set[id.String()] = struct{}{}
	}
	g.gateways.Store(set)
}

func (g *relayOnlyGater) SetGateway(id peer.ID) {
	g.SetGateways([]peer.ID{id})
}

func (g *relayOnlyGater) isDirectGatewayAddr(id peer.ID, addr ma.Multiaddr) bool {
	value := g.gateways.Load()
	if value == nil {
		return false
	}
	set, ok := value.(map[string]struct{})
	if !ok {
		return false
	}
	if _, ok := set[id.String()]; !ok {
		return false
	}
	_, err := addr.ValueForProtocol(ma.P_CIRCUIT)
	return err != nil
}

func (g *relayOnlyGater) InterceptPeerDial(peer.ID) bool { return true }

func (g *relayOnlyGater) InterceptAddrDial(id peer.ID, addr ma.Multiaddr) bool {
	return !g.isDirectGatewayAddr(id, addr)
}

func (g *relayOnlyGater) InterceptAccept(network.ConnMultiaddrs) bool { return true }

func (g *relayOnlyGater) InterceptSecured(network.Direction, peer.ID, network.ConnMultiaddrs) bool {
	return true
}

func (g *relayOnlyGater) InterceptUpgraded(network.Conn) (bool, control.DisconnectReason) {
	return true, 0
}

type relayEndpoint struct {
	full string
	info peer.AddrInfo
}

type relayHealth struct {
	cfg            config
	node           *p2p.Node
	all            []relayEndpoint
	active         []string
	registered     []string
	base           gatewayState
	registerFailed bool
}

func (h *relayHealth) run(ctx context.Context) {
	ticker := time.NewTicker(h.cfg.relayHealth)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.check(ctx)
		}
	}
}

func (h *relayHealth) check(ctx context.Context) {
	active := make(map[string]bool, len(h.active))
	for _, full := range h.active {
		active[full] = true
	}
	changed := false
	for _, relay := range h.all {
		if active[relay.full] {
			if relayPing(ctx, h.node, relay.info) {
				continue
			}
			_ = h.node.Host.Network().ClosePeer(relay.info.ID)
			if err := reserveExternalRelay(ctx, h.node, relay.info); err == nil {
				fmt.Printf("relay health: %s re-reserved\n", relay.full)
				continue
			}
			delete(active, relay.full)
			changed = true
			fmt.Printf("relay health: %s unavailable\n", relay.full)
			continue
		}
		if err := reserveExternalRelay(ctx, h.node, relay.info); err != nil {
			continue
		}
		active[relay.full] = true
		changed = true
		fmt.Printf("relay health: %s recovered\n", relay.full)
	}
	if changed {
		h.active = orderedRelays(h.all, active)
		fmt.Printf("relay health: active=%d/%d relays=%s\n",
			len(h.active), len(h.all), strings.Join(h.active, ","))
		if len(h.active) > 0 {
			h.writeState()
		}
	}
	if len(h.active) > 0 && !sameStrings(h.active, h.registered) {
		h.register(ctx)
	}
}

func relayPing(ctx context.Context, node *p2p.Node, info peer.AddrInfo) bool {
	if node.Host.Network().Connectedness(info.ID) != network.Connected {
		return false
	}
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	select {
	case result := <-node.Ping.Ping(pingCtx, info.ID):
		return result.Error == nil
	case <-pingCtx.Done():
		return false
	}
}

func reserveExternalRelay(ctx context.Context, node *p2p.Node, info peer.AddrInfo) error {
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	err := node.Host.Connect(dialCtx, info)
	cancel()
	if err != nil {
		return err
	}
	reserveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, err = circuitclient.Reserve(reserveCtx, node.Host, info)
	cancel()
	if err != nil {
		_ = node.Host.Network().ClosePeer(info.ID)
	}
	return err
}

func orderedRelays(all []relayEndpoint, active map[string]bool) []string {
	out := make([]string, 0, len(active))
	for _, relay := range all {
		if active[relay.full] {
			out = append(out, relay.full)
		}
	}
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (h *relayHealth) writeState() {
	circuits := make([]string, 0, len(h.active))
	for _, full := range h.active {
		circuit, err := circuitForRelay(full, h.node.Host.ID())
		if err != nil {
			fmt.Printf("relay health: build circuit: %v\n", err)
			return
		}
		circuits = append(circuits, circuit)
	}
	st := h.base
	st.Relay = h.active[0]
	st.Relays = append([]string(nil), h.active...)
	st.Circuit = circuits[0]
	st.Circuits = circuits
	if err := writeJSONAtomic(h.cfg.stateFile, st); err != nil {
		fmt.Printf("relay health: write gateway state: %v\n", err)
		return
	}
	fmt.Printf("gateway relay state updated: relays=%d\n", len(h.active))
}

func (h *relayHealth) register(ctx context.Context) {
	if _, err := registerGatewayWithCenter(ctx, h.cfg, h.node, append([]string(nil), h.active...)); err != nil {
		if !h.registerFailed {
			fmt.Printf("relay health: gateway re-register failed: %v\n", err)
			h.registerFailed = true
		}
		return
	}
	h.registerFailed = false
	h.registered = append([]string(nil), h.active...)
	fmt.Printf("overlay gateway re-registered: relays=%d\n", len(h.active))
}

func newRelayService(node *p2p.Node) (*relayv2.Relay, error) {
	res := relayv2.DefaultResources()
	res.MaxReservations = 64
	res.MaxCircuits = 1024
	res.ReservationTTL = time.Hour
	res.Limit = nil // overlay traffic is long-lived; do not use fallback limits.
	return relayv2.New(node.Host, relayv2.WithResources(res))
}

// parseRelayAddr parses an external relay address that must include the relay
// peer ID, e.g. /ip4/192.168.99.1/udp/47011/quic-v1/p2p/12D3Koo...
func parseRelayAddr(s string) (peer.AddrInfo, error) {
	addr, err := ma.NewMultiaddr(s)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("relay-addr: %w", err)
	}
	ai, err := peer.AddrInfoFromP2pAddr(addr)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("relay-addr must include /p2p/<peer-id>: %w", err)
	}
	if len(ai.Addrs) == 0 {
		return peer.AddrInfo{}, errors.New("relay-addr has no transport address")
	}
	return *ai, nil
}

// circuitForRelay builds the relay-only circuit address from a full relay
// multiaddr (including /p2p/<relay-peer>).
func circuitForRelay(relayFull string, dest peer.ID) (string, error) {
	relay, err := ma.NewMultiaddr(relayFull)
	if err != nil {
		return "", fmt.Errorf("relay addr: %w", err)
	}
	return relay.Encapsulate(ma.StringCast("/p2p-circuit/p2p/" + dest.String())).String(), nil
}

func circuitAddr(relay peer.AddrInfo, dest peer.ID) (string, error) {
	if len(relay.Addrs) == 0 {
		return "", errors.New("relay has no addresses")
	}
	return relay.Addrs[0].Encapsulate(ma.StringCast(fmt.Sprintf(
		"/p2p/%s/p2p-circuit/p2p/%s", relay.ID, dest,
	))).String(), nil
}

func assertRelayed(node *p2p.Node, dest peer.ID) error {
	conns := node.Host.Network().ConnsToPeer(dest)
	if len(conns) == 0 {
		return errors.New("no connection to gateway")
	}
	if _, err := conns[0].RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
		return fmt.Errorf("connection is not relayed: %s", conns[0].RemoteMultiaddr())
	}
	return nil
}

type netState struct {
	dev        *rawTun
	ifName     string
	oldForward string
	hasNft     bool
	hasRoute   bool
	hasAddr    bool
	addr       string
	routes     []string
}

// rawTun is a minimal Linux TUN without IFF_VNET_HDR: reads and writes are raw
// IPv4/IPv6 packets, which keeps this PoC focused on the L3/NAT path.
type rawTun struct {
	file   *os.File
	ifName string
}

func createRawTUN(name string) (*rawTun, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &rawTun{file: os.NewFile(uintptr(fd), "/dev/net/tun"), ifName: name}, nil
}

func (t *rawTun) Read(p []byte) (int, error)  { return t.file.Read(p) }
func (t *rawTun) Write(p []byte) (int, error) { return t.file.Write(p) }
func (t *rawTun) Close() error                { return t.file.Close() }

func setupNetwork(ctx context.Context, cfg config) (*netState, error) {
	if out, err := exec.Command("ip", "link", "show", cfg.tunName).CombinedOutput(); err == nil {
		return nil, fmt.Errorf("TUN %s already exists: %s", cfg.tunName, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "route", "show", tunRoute).CombinedOutput(); err == nil && strings.TrimSpace(string(out)) != "" {
		return nil, fmt.Errorf("route %s already exists: %s", tunRoute, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("nft", "list", "table", "ip", nftTable).CombinedOutput(); err == nil {
		return nil, fmt.Errorf("nft table ip %s already exists: %s", nftTable, strings.TrimSpace(string(out)))
	}

	dev, err := createRawTUN(cfg.tunName)
	if err != nil {
		return nil, fmt.Errorf("create TUN: %w", err)
	}
	ifName := dev.ifName
	ns := &netState{dev: dev, ifName: ifName}
	success := false
	defer func() {
		if !success {
			ns.close()
		}
	}()

	oldForward, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return nil, fmt.Errorf("read ip_forward: %w", err)
	}
	ns.oldForward = strings.TrimSpace(string(oldForward))
	if ns.oldForward != "1" {
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
			return nil, fmt.Errorf("enable ip_forward: %w", err)
		}
	}

	if err := runCmd(ctx, "ip", "link", "set", "dev", ifName, "up", "mtu", fmt.Sprint(cfg.mtu)); err != nil {
		return nil, err
	}
	if err := runCmd(ctx, "ip", "addr", "replace", tunAddr, "dev", ifName); err != nil {
		return nil, err
	}
	ns.hasAddr = true
	ns.addr = tunAddr
	if err := runCmd(ctx, "ip", "route", "replace", tunRoute, "dev", ifName); err != nil {
		return nil, err
	}
	ns.hasRoute = true
	ns.routes = []string{tunRoute}

	allowedVirtual := cfg.targetVirtual.String()
	extraDNAT := ""
	if cfg.udpReal.IsValid() {
		allowedVirtual += ", " + udpVirtual.String()
		extraDNAT = fmt.Sprintf("    ip daddr %s counter dnat to %s\n", udpVirtual, cfg.udpReal)
	}

	aclTarget := fmt.Sprintf("{ %s }", allowedVirtual)
	setDef := ""
	aclJump := ""
	aclChain := ""
	if cfg.centerState != "" {
		setDef = "  set allowed_dst {\n    type ipv4_addr\n    flags interval\n  }\n"
		aclTarget = "@allowed_dst"
		aclJump = fmt.Sprintf("    iifname \"%s\" jump acl_dynamic\n", ifName)
		aclChain = "  chain acl_dynamic {\n  }\n"
	}

	script := fmt.Sprintf(`table ip %s {
%s  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    counter comment "prerouting-total"
    ip saddr %s counter comment "client-src-in"
    ip daddr %s counter comment "virt-dst-in"
    ip protocol icmp counter comment "icmp-in"
    ip daddr %s counter dnat to %s
%s  }
  chain output {
    type filter hook output priority filter; policy accept;
    ip saddr %s counter comment "client-src-output"
    ip daddr %s counter comment "virt-dst-output"
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    counter comment "postrouting-total"
    ip saddr %s counter comment "client-src-post"
    ip saddr %s oifname "%s" counter snat to %s
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    ct state established,related counter accept
    iifname "%s" oifname "%s" counter accept
    iifname "%s" oifname "%s" counter accept
  }
%s  chain acl {
    type filter hook prerouting priority raw; policy accept;
    iifname "%s" ip saddr != %s counter drop comment "deny-spoofed-src"
%s    iifname "%s" ip daddr != %s counter drop comment "deny-virt-dst"
  }
}
`, nftTable, setDef,
		clientPool, cfg.targetVirtual, cfg.targetVirtual, cfg.targetReal, extraDNAT,
		clientPool, cfg.targetVirtual,
		clientPool, clientPool, cfg.lanIface, cfg.gatewayIP,
		ifName, cfg.lanIface, cfg.lanIface, ifName,
		aclChain, ifName, clientPool, aclJump, ifName, aclTarget)
	if err := runNft(ctx, script); err != nil {
		return nil, err
	}
	ns.hasNft = true
	success = true
	dumpHostDiag(ctx, ifName, cfg)
	return ns, nil
}

func dumpHostDiag(ctx context.Context, ifName string, cfg config) {
	for _, args := range [][]string{
		{"-s", "link", "show", ifName},
		{"route", "get", cfg.targetVirtual.String()},
		{"route", "get", cfg.targetReal.String()},
	} {
		out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
		text := strings.TrimSpace(string(out))
		if err != nil {
			fmt.Printf("diag ip %s: %v: %s\n", strings.Join(args, " "), err, text)
			continue
		}
		fmt.Printf("diag ip %s:\n%s\n", strings.Join(args, " "), text)
	}
	for _, path := range []string{
		"/proc/sys/net/ipv4/ip_forward",
		"/proc/sys/net/ipv4/conf/all/rp_filter",
		"/proc/sys/net/ipv4/conf/" + cfg.lanIface + "/rp_filter",
	} {
		if b, err := os.ReadFile(path); err == nil {
			fmt.Printf("diag %s=%s\n", path, strings.TrimSpace(string(b)))
		}
	}
	if out, err := exec.CommandContext(ctx, "conntrack", "-L", "-s", cfg.clientIP.String()).CombinedOutput(); err != nil {
		fmt.Printf("diag conntrack: %v: %s\n", err, strings.TrimSpace(string(out)))
	} else {
		fmt.Printf("diag conntrack from %s:\n%s\n", cfg.clientIP, strings.TrimSpace(string(out)))
	}
}

func (n *netState) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if n.hasNft {
		_, _ = exec.CommandContext(ctx, "nft", "delete", "table", "ip", nftTable).CombinedOutput()
	}
	if n.hasRoute {
		for _, route := range n.routes {
			_, _ = exec.CommandContext(ctx, "ip", "route", "del", route, "dev", n.ifName).CombinedOutput()
		}
	}
	if n.hasAddr && n.addr != "" {
		_, _ = exec.CommandContext(ctx, "ip", "addr", "del", n.addr, "dev", n.ifName).CombinedOutput()
	}
	if n.dev != nil {
		_ = n.dev.Close()
	}
	_, _ = exec.CommandContext(ctx, "ip", "link", "del", n.ifName).CombinedOutput()
	if n.oldForward != "" && n.oldForward != "1" {
		_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte(n.oldForward+"\n"), 0o644)
	}
}

func runCmd(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runNft(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// packetHub owns the single gateway TUN reader. A per-stream reader would
// compete for packets across reconnects; the hub fans return packets out to
// the currently registered streams instead. This PoC has one client, so
// fan-out is sufficient; multi-client routing needs a per-client map.
type packetHub struct {
	dev     *rawTun
	mu      sync.Mutex
	streams map[network.Stream]struct{}
	started bool
}

func newPacketHub(dev *rawTun) *packetHub {
	return &packetHub{dev: dev, streams: make(map[network.Stream]struct{})}
}

func (h *packetHub) add(stream network.Stream) {
	h.mu.Lock()
	h.streams[stream] = struct{}{}
	start := !h.started
	h.started = true
	h.mu.Unlock()
	if start {
		go h.readTUN()
	}
}

func (h *packetHub) remove(stream network.Stream) {
	h.mu.Lock()
	delete(h.streams, stream)
	h.mu.Unlock()
}

func (h *packetHub) readTUN() {
	buf := make([]byte, 65535)
	for {
		n, err := h.dev.Read(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue // PoC is IPv4-only.
		}
		fmt.Printf("gateway <- TUN: %dB %s first=%x\n", len(pkt), packetSummary(pkt), pkt[:min(24, len(pkt))])
		h.mu.Lock()
		for stream := range h.streams {
			if err := writeFrame(stream, pkt); err != nil {
				delete(h.streams, stream)
				_ = stream.Close()
			}
		}
		h.mu.Unlock()
	}
}

func updateGatewayACL(ctx context.Context, cfg config, rules []*tpproto.OverlayAclRule, clients []*tpproto.OverlayClientBinding, last *string) error {
	if cfg.centerState == "" {
		return nil
	}
	targets := []netip.Addr{cfg.targetVirtual}
	if cfg.udpReal.IsValid() {
		targets = append(targets, udpVirtual)
	}
	update, err := buildGatewayACLScript(nftTable, rules, clients, targets)
	if err != nil {
		return err
	}
	// Sync runs several times per second; skipping identical snapshots keeps
	// nft counters stable and avoids needless ruleset churn.
	if update.Script == *last {
		return nil
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(update.Script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft ACL update: %w: %s", err, strings.TrimSpace(string(out)))
	}
	*last = update.Script
	fmt.Printf("gateway ACL: %d allow rules, %d deny rules, %d allowed destinations %v\n",
		update.AllowRules, update.DenyRules, len(update.Allowed), update.Allowed)
	return nil
}

type clientPolicy interface {
	allowed(remote peer.ID) (netip.Addr, bool)
}

type staticClientPolicy struct {
	addr netip.Addr
}

func (p staticClientPolicy) allowed(peer.ID) (netip.Addr, bool) {
	return p.addr, p.addr.IsValid()
}

// syncedClientPolicy maps a client's libp2p peer to the VIP assigned by the
// center. It is replaced atomically on each gateway sync.
type syncedClientPolicy struct {
	mu     sync.RWMutex
	byPeer map[peer.ID]netip.Addr
}

func newSyncedClientPolicy() *syncedClientPolicy {
	return &syncedClientPolicy{byPeer: make(map[peer.ID]netip.Addr)}
}

func (p *syncedClientPolicy) replace(clients []*tpproto.OverlayClientBinding) int {
	next := make(map[peer.ID]netip.Addr, len(clients))
	for _, binding := range clients {
		if binding == nil || len(binding.GetPeerId()) == 0 || binding.GetVirtualIp() == "" {
			continue
		}
		addr, err := netip.ParseAddr(binding.GetVirtualIp())
		if err != nil || !addr.Is4() {
			continue
		}
		next[peer.ID(binding.GetPeerId())] = addr
	}
	p.mu.Lock()
	p.byPeer = next
	p.mu.Unlock()
	return len(next)
}

func (p *syncedClientPolicy) allowed(remote peer.ID) (netip.Addr, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	addr, ok := p.byPeer[remote]
	return addr, ok
}

type gatewayBindingState struct {
	DeviceID  uint64   `json:"device_id"`
	PeerID    string   `json:"peer_id"`
	VirtualIP string   `json:"virtual_ip"`
	Networks  []uint64 `json:"networks"`
}

type gatewayBindingsState struct {
	PolicyRevision uint64                `json:"policy_revision"`
	Network        uint64                `json:"network"`
	Clients        []gatewayBindingState `json:"clients"`
}

func runGatewaySync(ctx context.Context, cfg config, gatewayNode *p2p.Node, policy *syncedClientPolicy) {
	state, err := readCenterState(cfg.centerState)
	if err != nil {
		fmt.Printf("gateway sync: read center state: %v\n", err)
		return
	}
	interval := cfg.syncInterval
	if interval <= 0 {
		interval = time.Second
	}
	waitSec := uint32(0)
	if cfg.syncWait >= time.Second {
		waitSec = uint32(cfg.syncWait / time.Second)
	}
	var since uint64
	var lastACL string
	for {
		resp, err := callCenter(ctx, gatewayNode, state, &tpproto.OverlayRequest{
			Kind: &tpproto.OverlayRequest_GatewaySync{GatewaySync: &tpproto.OverlayGatewaySyncRequest{
				PeerId:        []byte(gatewayNode.Host.ID()),
				NetworkUid:    cfg.network,
				SinceRevision: since,
				WaitSec:       waitSec,
			}},
		})
		if err != nil {
			fmt.Printf("gateway sync failed: %v\n", err)
		} else if centerErr := resp.GetError(); centerErr != nil {
			fmt.Printf("gateway sync error: %s (%s)\n", centerErr.Message, centerErr.Code)
		} else if syncResp := resp.GetGatewaySync(); syncResp != nil {
			if err := updateGatewayACL(ctx, cfg, syncResp.Acl, syncResp.Clients, &lastACL); err != nil {
				fmt.Printf("gateway sync: update ACL: %v\n", err)
			} else {
				count := policy.replace(syncResp.Clients)
				if cfg.bindingsFile != "" {
					snapshot := gatewayBindingsState{PolicyRevision: syncResp.PolicyRevision, Network: cfg.network}
					for _, binding := range syncResp.Clients {
						snapshot.Clients = append(snapshot.Clients, gatewayBindingState{
							DeviceID:  binding.GetDeviceId(),
							PeerID:    peer.ID(binding.GetPeerId()).String(),
							VirtualIP: binding.GetVirtualIp(),
							Networks:  binding.GetNetworks(),
						})
					}
					if err := writeJSONAtomic(cfg.bindingsFile, snapshot); err != nil {
						fmt.Printf("gateway sync: write bindings: %v\n", err)
					}
				}
				fmt.Printf("gateway sync: revision=%d clients=%d active=%d\n", syncResp.PolicyRevision, len(syncResp.Clients), count)
				since = syncResp.PolicyRevision
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func handleGatewayStream(stream network.Stream, hub *packetHub, timeout time.Duration, policy clientPolicy) {
	defer stream.Close()
	defer hub.remove(stream)
	hub.add(stream)
	if timeout > 0 {
		_ = stream.SetDeadline(time.Now().Add(timeout))
	}
	remote := stream.Conn().RemotePeer()
	fmt.Printf("gateway overlay stream from %s\n", remote)

	// client -> TUN: inbound virtual packets enter the kernel, where DNAT/SNAT
	// and forwarding send them to the real LAN target.
	for {
		pkt, err := readFrame(stream)
		if err != nil {
			return
		}
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue // PoC is IPv4-only.
		}
		allowed, ok := policy.allowed(remote)
		if !ok {
			fmt.Printf("gateway drop: no client binding for %s %s\n", remote, packetSummary(pkt))
			continue
		}
		// The stream belongs to one client; reject inner spoofing even when the
		// forged source is inside the overlay pool (the nft ACL is defense in
		// depth for sources outside the pool).
		if src := packetSource(pkt); src != allowed {
			fmt.Printf("gateway drop spoofed source: %s (expected %s for %s) %s\n",
				src, allowed, remote, packetSummary(pkt))
			continue
		}
		fmt.Printf("gateway <- client: %dB %s\n", len(pkt), packetSummary(pkt))
		if err := writeTun(hub.dev, pkt); err != nil {
			fmt.Printf("gateway TUN write failed: %v\n", err)
			return
		}
	}
}

func packetSource(packet []byte) netip.Addr {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(packet[12:16]))
}

func writeTun(dev *rawTun, packet []byte) error {
	n, err := dev.Write(packet)
	fmt.Printf("gateway TUN write: packet=%dB wrote=%d err=%v head=%x\n",
		len(packet), n, err, packet[:min(32, len(packet))])
	if err != nil {
		return fmt.Errorf("write TUN: %w", err)
	}
	if n != len(packet) {
		return fmt.Errorf("short TUN write: %d/%d", n, len(packet))
	}
	return nil
}

func runClient(ctx context.Context, client *p2p.Node, gateway peer.ID, cfg config) error {
	stream, err := client.Host.NewStream(ctx, gateway, streamProto)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(cfg.timeout))

	if err := probeICMP(stream, cfg); err != nil {
		return err
	}
	if err := probeTCP(stream, cfg); err != nil {
		return err
	}
	if cfg.udpReal.IsValid() {
		if err := probeUDP(stream, cfg); err != nil {
			return err
		}
	}
	if err := probeDenied(stream, cfg); err != nil {
		return err
	}
	return probeSpoof(stream, cfg)
}

func probeUDP(stream network.Stream, cfg config) error {
	srcPort := uint16(40000 + time.Now().UnixNano()%20000)
	payload := []byte("tporter-udp-poc")
	pkt := buildUDP(cfg.clientIP, udpVirtual, srcPort, udpPort, payload)
	fmt.Printf("client udp-probe -> gateway: %dB %s\n", len(pkt), packetSummary(pkt))
	if err := writeFrame(stream, pkt); err != nil {
		return err
	}
	got, err := readFramesFor(stream, 3*time.Second, func(reply []byte) bool {
		return isUDPReply(reply, cfg.clientIP, udpVirtual, srcPort, udpPort, payload)
	})
	if err != nil {
		return fmt.Errorf("udp probe: %w", err)
	}
	if !got {
		return fmt.Errorf("no UDP reply from %s:%d", udpVirtual, udpPort)
	}
	fmt.Println("UDP echo received")
	return nil
}

func buildUDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)

	pseudo := make([]byte, 12+len(udp))
	s := src.As4()
	d := dst.As4()
	copy(pseudo[0:4], s[:])
	copy(pseudo[4:8], d[:])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udp)))
	copy(pseudo[12:], udp)
	sum := checksum(pseudo)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], sum)
	return buildIPv4(src, dst, 17, udp)
}

func isUDPReply(packet []byte, client, server netip.Addr, clientPort, serverPort uint16, payload []byte) bool {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 17 {
		return false
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl+8 {
		return false
	}
	src := netip.AddrFrom4([4]byte(packet[12:16]))
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	if src != server || dst != client {
		return false
	}
	udp := packet[ihl:]
	if binary.BigEndian.Uint16(udp[0:2]) != serverPort ||
		binary.BigEndian.Uint16(udp[2:4]) != clientPort {
		return false
	}
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length < 8 || len(udp) < length {
		return false
	}
	return bytes.Equal(udp[8:length], payload)
}

func probeDenied(stream network.Stream, cfg config) error {
	denied := netip.AddrFrom4([4]byte{10, 241, 2, 81})
	if denied == cfg.targetVirtual {
		denied = netip.AddrFrom4([4]byte{10, 241, 2, 82})
	}
	id := uint16(time.Now().UnixNano() ^ int64(os.Getpid()) ^ 0x5151)
	pkt := buildEchoRequest(cfg.clientIP, denied, id, 1)
	fmt.Printf("client denied-probe -> gateway: %dB %s\n", len(pkt), packetSummary(pkt))
	if err := writeFrame(stream, pkt); err != nil {
		return err
	}
	got, err := readFramesFor(stream, 400*time.Millisecond, func(reply []byte) bool {
		return isEchoReply(reply, cfg.clientIP, denied, id, 1)
	})
	if err != nil {
		return fmt.Errorf("denied probe: %w", err)
	}
	if got {
		return fmt.Errorf("gateway forwarded denied destination %s", denied)
	}
	fmt.Println("denied destination correctly dropped (check deny-virt-dst counter)")
	return nil
}

func probeSpoof(stream network.Stream, cfg config) error {
	spoof := netip.AddrFrom4([4]byte{10, 240, 99, 99})
	id := uint16(time.Now().UnixNano() ^ int64(os.Getpid()) ^ 0x5353)
	pkt := buildEchoRequest(spoof, cfg.targetVirtual, id, 1)
	fmt.Printf("client spoof-probe -> gateway: %dB %s\n", len(pkt), packetSummary(pkt))
	if err := writeFrame(stream, pkt); err != nil {
		return err
	}
	got, err := readFramesFor(stream, 400*time.Millisecond, func(reply []byte) bool {
		return isEchoReply(reply, spoof, cfg.targetVirtual, id, 1)
	})
	if err != nil {
		return fmt.Errorf("spoof probe: %w", err)
	}
	if got {
		return errors.New("gateway forwarded a spoofed source")
	}
	fmt.Println("spoofed source correctly dropped")
	return nil
}

func readFramesFor(stream network.Stream, timeout time.Duration, match func([]byte) bool) (bool, error) {
	if err := stream.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return false, err
	}
	defer stream.SetReadDeadline(time.Time{})
	for {
		pkt, err := readFrame(stream)
		if err != nil {
			if isTimeout(err) {
				return false, nil
			}
			return false, err
		}
		if match(pkt) {
			return true, nil
		}
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func probeICMP(stream network.Stream, cfg config) error {
	// A fresh ICMP identifier forces a new conntrack entry, so the NAT chains
	// are evaluated instead of reusing a mapping from a previous run.
	id := uint16(time.Now().UnixNano() ^ int64(os.Getpid()))
	const seq = 1
	packet := buildEchoRequest(cfg.clientIP, cfg.targetVirtual, id, seq)
	fmt.Printf("client -> gateway: %dB %s id=%#04x seq=%d\n", len(packet), packetSummary(packet), id, seq)
	if err := writeFrame(stream, packet); err != nil {
		return err
	}
	for {
		reply, err := readFrame(stream)
		if err != nil {
			return fmt.Errorf("wait ICMP reply: %w", err)
		}
		if !isEchoReply(reply, cfg.clientIP, cfg.targetVirtual, id, seq) {
			continue
		}
		fmt.Printf("client <- gateway: %dB %s\n", len(reply), packetSummary(reply))
		return nil
	}
}

func probeTCP(stream network.Stream, cfg config) error {
	srcPort := uint16(30000 + time.Now().UnixNano()%20000)
	const dstPort = 443
	seq := uint32(time.Now().UnixNano())
	syn := tcpPacket(cfg.clientIP, cfg.targetVirtual, srcPort, dstPort, seq, 0, 0x02)
	fmt.Printf("client -> gateway: %dB %s\n", len(syn), packetSummary(syn))
	if err := writeFrame(stream, syn); err != nil {
		return err
	}
	for {
		reply, err := readFrame(stream)
		if err != nil {
			return fmt.Errorf("wait TCP SYN-ACK: %w", err)
		}
		serverSeq, ok := isSYNACK(reply, cfg.clientIP, cfg.targetVirtual, srcPort, dstPort, seq)
		if !ok {
			continue
		}
		fmt.Printf("client <- gateway: %dB %s\n", len(reply), packetSummary(reply))
		rst := tcpPacket(cfg.clientIP, cfg.targetVirtual, srcPort, dstPort, serverSeq+1, 0, 0x04)
		if err := writeFrame(stream, rst); err != nil {
			return err
		}
		// Let the kernel forward the RST before the caller tears down nft/TUN.
		time.Sleep(50 * time.Millisecond)
		return nil
	}
}

func dumpNft(_ context.Context) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-a", "list", "table", "ip", nftTable).CombinedOutput()
	if err != nil {
		fmt.Printf("nft dump failed: %v: %s\n", err, strings.TrimSpace(string(out)))
		return
	}
	fmt.Printf("nft counters:\n%s\n", strings.TrimSpace(string(out)))
}

func packetSummary(packet []byte) string {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return "non-ipv4"
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl {
		return "bad-ipv4"
	}
	src := netip.AddrFrom4([4]byte(packet[12:16]))
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	proto := packet[9]
	extra := ""
	switch proto {
	case 1:
		if len(packet) >= ihl+1 {
			extra = fmt.Sprintf(" icmp-type=%d", packet[ihl])
		}
	case 6:
		if len(packet) >= ihl+20 {
			sport := binary.BigEndian.Uint16(packet[ihl:])
			dport := binary.BigEndian.Uint16(packet[ihl+2:])
			extra = fmt.Sprintf(" tcp=%d->%d flags=%#02x", sport, dport, packet[ihl+13])
		}
	}
	return fmt.Sprintf("%s -> %s proto=%d%s", src, dst, proto, extra)
}

func writeFrame(stream network.Stream, packet []byte) error {
	if len(packet) == 0 || len(packet) > 65535 {
		return fmt.Errorf("frame length %d out of range", len(packet))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(packet)))
	if _, err := stream.Write(hdr[:]); err != nil {
		return fmt.Errorf("write frame length: %w", err)
	}
	if _, err := stream.Write(packet); err != nil {
		return fmt.Errorf("write frame payload: %w", err)
	}
	return nil
}

func readFrame(stream network.Stream) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 65535 {
		return nil, fmt.Errorf("invalid frame length %d", n)
	}
	pkt := make([]byte, n)
	if _, err := io.ReadFull(stream, pkt); err != nil {
		return nil, err
	}
	return pkt, nil
}

func buildIPv4(src, dst netip.Addr, proto byte, payload []byte) []byte {
	ip := make([]byte, 20+len(payload))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], 0x4242)
	ip[8] = 64
	ip[9] = proto
	s := src.As4()
	d := dst.As4()
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip[:20]))
	copy(ip[20:], payload)
	return ip
}

func buildEchoRequest(src, dst netip.Addr, id, seq uint16) []byte {
	payload := []byte("tporter-overlay-poc")
	icmp := make([]byte, 8+len(payload))
	icmp[0] = 8 // echo request
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], checksum(icmp))
	return buildIPv4(src, dst, 1, icmp)
}

func tcpPacket(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags byte) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 0xffff)

	pseudo := make([]byte, 12+len(tcp))
	s := src.As4()
	d := dst.As4()
	copy(pseudo[0:4], s[:])
	copy(pseudo[4:8], d[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo))
	return buildIPv4(src, dst, 6, tcp)
}

func isEchoReply(packet []byte, client, target netip.Addr, id, seq uint16) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 || packet[9] != 1 {
		return false
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl+8 {
		return false
	}
	src := netip.AddrFrom4([4]byte(packet[12:16]))
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	if src != target || dst != client {
		return false
	}
	icmp := packet[ihl:]
	return icmp[0] == 0 && binary.BigEndian.Uint16(icmp[4:6]) == id &&
		binary.BigEndian.Uint16(icmp[6:8]) == seq
}

func isSYNACK(packet []byte, client, target netip.Addr, srcPort, dstPort uint16, seq uint32) (uint32, bool) {
	if len(packet) < 40 || packet[0]>>4 != 4 || packet[9] != 6 {
		return 0, false
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < 20 || len(packet) < ihl+20 {
		return 0, false
	}
	src := netip.AddrFrom4([4]byte(packet[12:16]))
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	if src != target || dst != client {
		return 0, false
	}
	tcp := packet[ihl:]
	if binary.BigEndian.Uint16(tcp[0:2]) != dstPort ||
		binary.BigEndian.Uint16(tcp[2:4]) != srcPort {
		return 0, false
	}
	if tcp[13]&0x12 != 0x12 || binary.BigEndian.Uint32(tcp[8:12]) != seq+1 {
		return 0, false
	}
	return binary.BigEndian.Uint32(tcp[4:8]), true
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
