// tporter-client-driver is a headless Linux overlay client used by the
// isolated E2E scripts. It exercises the production engine (enroll/unlock,
// join/sync/heartbeat, relay-only streams) with the built-in TUN capture.
// It is not shipped to users.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"

	"github.com/lanmusec/teleporter/porter/engine/device"
	"github.com/lanmusec/teleporter/porter/engine/engine"
	protocol "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
)

type savedState struct {
	Center     string `json:"center"`
	DeviceName string `json:"device_name"`
	DeviceKey  string `json:"device_key"`
	Credential string `json:"credential"`
}

type readyState struct {
	VirtualIP    string                   `json:"virtual_ip"`
	PeerID       string                   `json:"peer_id"`
	Routes       []string                 `json:"routes"`
	Gateway      string                   `json:"gateway,omitempty"`
	RelayAddrs   []string                 `json:"relay_addrs,omitempty"`
	ActiveRelay  string                   `json:"active_relay,omitempty"`
	Capture      string                   `json:"capture_state,omitempty"`
	Networks     []uint64                 `json:"networks,omitempty"`
	AccessGrants []engine.AccessGrantView `json:"access_grants,omitempty"`
	Gateways     []engine.GatewayView     `json:"gateways,omitempty"`
}

type driver struct {
	mu        sync.Mutex
	state     savedState
	path      string
	readyPath string
	ready     bool
	log       *slog.Logger
}

func main() {
	var (
		center       = flag.String("center", "", "center multiaddr including /p2p/<id>")
		user         = flag.String("user", "admin", "enroll username")
		password     = flag.String("password", "", "enroll password (or TP_CENTER_PASS)")
		deviceName   = flag.String("device-name", "overlay-e2e-client", "device name")
		statePath    = flag.String("state", "", "device key/credential state file")
		readyPath    = flag.String("ready", "", "ready state JSON path")
		tun          = flag.String("tun", "tpovl0", "capture TUN name")
		mtu          = flag.Int("mtu", 1350, "capture MTU")
		helperSocket = flag.String("helper-socket", "", "privileged net-helper control socket")
		helperToken  = flag.String("helper-token-file", "", "file containing the net-helper control token")
		timeout      = flag.Duration("timeout", 0, "exit after this duration (0 = until signal)")
		readyTimeout = flag.Duration("ready-timeout", 45*time.Second, "wait for an active relay stream")
		logLevel     = flag.String("log-level", "debug", "debug|info|warn|error")
		relayOnly    = flag.Bool("relay-only", true, "disable DCUtR direct paths (E2E default)")
		logout       = flag.Bool("logout", false, "clear the saved credential and exit; keep the device key")
	)
	flag.Parse()
	if *center == "" {
		fmt.Fprintln(os.Stderr, "tporter-client-driver: -center is required")
		os.Exit(2)
	}
	if !*logout && *readyPath == "" {
		fmt.Fprintln(os.Stderr, "tporter-client-driver: -ready is required")
		os.Exit(2)
	}
	if *password == "" {
		*password = os.Getenv("TP_CENTER_PASS")
	}
	level := slog.LevelDebug
	switch *logLevel {
	case "debug":
	case "info":
		level = slog.LevelInfo
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		fmt.Fprintf(os.Stderr, "tporter-client-driver: invalid -log-level %q\n", *logLevel)
		os.Exit(2)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	d := &driver{path: *statePath, readyPath: *readyPath, log: logger}
	if err := d.load(*center); err != nil && !errors.Is(err, os.ErrNotExist) {
		logger.Warn("ignoring saved client state", "err", err)
	}

	if *logout {
		if *statePath == "" {
			logger.Error("-logout requires -state")
			os.Exit(2)
		}
		if err := d.load(*center); err != nil {
			logger.Error("load saved client identity", "err", err)
			os.Exit(1)
		}
		d.mu.Lock()
		d.state.Credential = ""
		d.mu.Unlock()
		if err := d.save(); err != nil {
			logger.Error("save logged-out client state", "err", err)
			os.Exit(1)
		}
		logger.Info("overlay client logged out", "peer_key_retained", d.state.DeviceKey != "")
		return
	}

	settings := engine.Settings{EnableCapture: *helperSocket == "", TunName: *tun, MTU: *mtu, RelayOnly: *relayOnly}
	if *helperSocket != "" {
		if *helperToken == "" {
			logger.Error("-helper-socket requires -helper-token-file")
			os.Exit(2)
		}
		raw, err := os.ReadFile(*helperToken)
		if err != nil {
			logger.Error("read helper token file", "err", err)
			os.Exit(1)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			logger.Error("helper token file is empty")
			os.Exit(1)
		}
		settings.HelperSocket = *helperSocket
		settings.HelperToken = token
	}
	eng, err := engine.New(settings, logger)
	if err != nil {
		logger.Error("engine init failed", "err", err)
		os.Exit(1)
	}
	eng.SetEmitter(d.handleEvent)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runCtx := ctx
	if *timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	d.mu.Lock()
	hasState := d.state.DeviceKey != "" && d.state.Credential != ""
	d.mu.Unlock()
	if hasState {
		priv, cred, err := d.keyAndCredential()
		if err != nil {
			logger.Error("load saved client identity", "err", err)
			eng.Shutdown()
			os.Exit(1)
		}
		res, err := eng.Unlock(runCtx, engine.UnlockParams{Center: *center, DeviceKey: priv, Credential: cred})
		if err != nil {
			logger.Error("unlock failed", "err", err)
			eng.Shutdown()
			os.Exit(1)
		}
		d.mu.Lock()
		d.state.Credential = res.Credential
		d.mu.Unlock()
		if err := d.save(); err != nil {
			logger.Warn("save client credential", "err", err)
		}
		logger.Info("overlay client unlocked", "vip", res.Status.VirtualIP, "peer", res.Status.PeerID)
	} else {
		if *password == "" {
			logger.Error("no saved identity and no enroll password")
			eng.Shutdown()
			os.Exit(1)
		}
		deviceKey, err := d.savedDeviceKey()
		if err != nil {
			logger.Error("load saved device key", "err", err)
			eng.Shutdown()
			os.Exit(1)
		}
		res, err := eng.Enroll(runCtx, engine.EnrollParams{
			Center: *center, Username: *user, Password: *password,
			DeviceName: *deviceName, Platform: runtime.GOOS, DeviceKey: deviceKey,
		})
		if err != nil {
			logger.Error("enroll failed", "err", err)
			eng.Shutdown()
			os.Exit(1)
		}
		d.mu.Lock()
		d.state = savedState{Center: *center, DeviceName: *deviceName, DeviceKey: res.DeviceKey, Credential: res.Credential}
		d.mu.Unlock()
		if err := d.save(); err != nil {
			logger.Error("save client state", "err", err)
			eng.Shutdown()
			os.Exit(1)
		}
		logger.Info("overlay client enrolled", "vip", res.Status.VirtualIP, "peer", res.Status.PeerID)
	}

	// Wait for the relayed data stream before reporting ready so the script
	// does not race ACL installation against the first packet.
	if err := waitActive(runCtx, eng, *readyTimeout); err != nil {
		logger.Error("overlay data stream did not become ready", "err", err, "status", eng.Status())
		eng.Shutdown()
		os.Exit(1)
	}
	if err := writeReady(*readyPath, eng.Status()); err != nil {
		logger.Error("write ready file", "err", err)
		eng.Shutdown()
		os.Exit(1)
	}
	d.mu.Lock()
	d.ready = true
	d.mu.Unlock()
	logger.Info("overlay client ready", "vip", eng.Status().VirtualIP, "relay", eng.Status().ActiveRelay)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-runCtx.Done():
			eng.Shutdown()
			if ctx.Err() != nil {
				logger.Info("overlay client stopped")
				return
			}
			logger.Error("overlay client timed out")
			os.Exit(1)
		case <-ticker.C:
			st := eng.Status()
			if st.State == engine.StateUnauthorized || st.State == engine.StateError {
				logger.Error("overlay session failed", "state", st.State, "err", st.LastError)
				eng.Shutdown()
				os.Exit(1)
			}
		}
	}
}

func waitActive(ctx context.Context, eng *engine.Engine, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		st := eng.Status()
		if st.ActiveRelay != "" {
			return nil
		}
		if st.State == engine.StateUnauthorized || st.State == engine.StateError {
			return fmt.Errorf("session state %s: %s", st.State, st.LastError)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func writeReady(path string, st engine.Status) error {
	ready := readyState{PeerID: st.PeerID, VirtualIP: st.VirtualIP, ActiveRelay: st.ActiveRelay, Capture: st.CaptureState}
	for _, r := range st.Routes {
		ready.Routes = append(ready.Routes, r.VirtualPrefix)
	}
	if len(st.Gateways) > 0 {
		ready.Gateway = st.Gateways[0].PeerID
		ready.RelayAddrs = st.Gateways[0].RelayAddrs
	}
	for _, n := range st.Networks {
		ready.Networks = append(ready.Networks, n.UID)
	}
	ready.AccessGrants = append([]engine.AccessGrantView(nil), st.AccessGrants...)
	ready.Gateways = append([]engine.GatewayView(nil), st.Gateways...)
	body, err := json.MarshalIndent(ready, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, body, 0o644)
}

func (d *driver) load(center string) error {
	if d.path == "" {
		return os.ErrNotExist
	}
	b, err := os.ReadFile(d.path)
	if err != nil {
		return err
	}
	var st savedState
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Center != center {
		return fmt.Errorf("state belongs to %q, not %q", st.Center, center)
	}
	d.mu.Lock()
	d.state = st
	d.mu.Unlock()
	return nil
}

func (d *driver) save() error {
	if d.path == "" {
		return nil
	}
	d.mu.Lock()
	body, err := json.MarshalIndent(d.state, "", "  ")
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return writeFileAtomic(d.path, body, 0o600)
}

func (d *driver) keyAndCredential() (libp2pcrypto.PrivKey, *protocol.DeviceCredential, error) {
	d.mu.Lock()
	keyB, keyErr := base64.StdEncoding.DecodeString(d.state.DeviceKey)
	credB, credErr := base64.StdEncoding.DecodeString(d.state.Credential)
	d.mu.Unlock()
	if keyErr != nil {
		return nil, nil, keyErr
	}
	if credErr != nil {
		return nil, nil, credErr
	}
	priv, err := device.Unmarshal(keyB)
	if err != nil {
		return nil, nil, err
	}
	cred, err := devicecred.Decode(credB)
	if err != nil {
		return nil, nil, err
	}
	return priv, cred, nil
}

func (d *driver) savedDeviceKey() (libp2pcrypto.PrivKey, error) {
	d.mu.Lock()
	raw := d.state.DeviceKey
	d.mu.Unlock()
	if raw == "" {
		return nil, nil
	}
	keyB, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	return device.Unmarshal(keyB)
}

func (d *driver) handleEvent(event string, data any) {
	if event == "status.changed" {
		if st, ok := data.(engine.Status); ok {
			d.mu.Lock()
			ready := d.ready
			path := d.readyPath
			d.mu.Unlock()
			if ready && st.State == engine.StateOnline && path != "" {
				if err := writeReady(path, st); err != nil {
					d.log.Warn("refresh ready state", "err", err)
				}
			}
		}
		return
	}
	if event != "credential.updated" {
		return
	}
	body, err := json.Marshal(data)
	if err != nil {
		return
	}
	var payload struct {
		Credential string `json:"credential"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Credential == "" {
		return
	}
	d.mu.Lock()
	d.state.Credential = payload.Credential
	d.mu.Unlock()
	if err := d.save(); err != nil {
		d.log.Warn("save refreshed client credential", "err", err)
	}
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tporter-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
