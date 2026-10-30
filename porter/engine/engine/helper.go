package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/localipc"
	"github.com/lanmusec/teleporter/shared/netconduit"
	"github.com/lanmusec/teleporter/shared/version"
)

const (
	helperCallTimeout      = 20 * time.Second
	helperPreflightTimeout = 5 * time.Second
)

type helperRPC struct {
	mu     sync.Mutex
	conn   net.Conn
	reader *rpc.Reader
	writer *rpc.Writer
	nextID uint64
}

func dialHelper(endpoint, token string) (*helperRPC, error) {
	if endpoint == "" {
		return nil, errors.New("engine: helper endpoint is required")
	}
	if token == "" {
		return nil, errors.New("engine: helper token is required")
	}
	conn, err := localipc.Dial(endpoint, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("engine: dial net-helper: %w", err)
	}
	return &helperRPC{conn: conn, reader: rpc.NewReader(conn), writer: rpc.NewWriter(conn)}, nil
}

func (h *helperRPC) call(ctx context.Context, method string, params, result any) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	deadline := time.Now().Add(helperCallTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = h.conn.SetDeadline(deadline)
	defer h.conn.SetDeadline(time.Time{})
	h.nextID++
	id := h.nextID
	if err := h.writer.WriteRequest(id, method, params); err != nil {
		return fmt.Errorf("engine: net-helper %s request: %w", method, err)
	}
	for {
		msg, err := h.reader.Read()
		if err != nil {
			return fmt.Errorf("engine: net-helper %s response: %w", method, err)
		}
		if msg.Kind == rpc.KindEvent {
			continue
		}
		if msg.Kind != rpc.KindResponse || msg.ID != id {
			return fmt.Errorf("engine: net-helper %s: unexpected message", method)
		}
		if msg.Error != nil {
			return &helperError{Code: msg.Error.Code, Message: msg.Error.Message}
		}
		if result == nil {
			return nil
		}
		if err := json.Unmarshal(msg.Result, result); err != nil {
			return fmt.Errorf("engine: net-helper %s decode: %w", method, err)
		}
		return nil
	}
}

func (h *helperRPC) close() {
	if h == nil || h.conn == nil {
		return
	}
	_ = h.conn.Close()
}

// verifyHelperHello validates the control protocol negotiation shared by the
// preflight and capture startup paths.
func verifyHelperHello(hello helperapi.HelloResult) error {
	if hello.ProtocolVersion != helperapi.ProtocolVersion {
		return fmt.Errorf("engine: net-helper protocol %q is not supported; update net-helper and the app (need %s)",
			hello.ProtocolVersion, helperapi.ProtocolVersion)
	}
	if !hasCapability(hello.Capabilities, helperapi.CapabilityAccessGrantRoutesV1) {
		return errors.New("engine: net-helper does not advertise access-grant-routes-v1; update net-helper and the app")
	}
	return nil
}

// preflightHelper checks that the configured helper is reachable and speaks the
// expected protocol without starting capture. It is a no-op when no helper
// socket is configured (headless capture or capture disabled).
func preflightHelper(ctx context.Context, settings Settings) error {
	if settings.HelperSocket == "" {
		return nil
	}
	control, err := dialHelper(settings.HelperSocket, settings.HelperToken)
	if err != nil {
		return err
	}
	defer control.close()
	var hello helperapi.HelloResult
	if err := control.call(ctx, "hello", helperapi.HelloParams{
		ProtocolVersion: helperapi.ProtocolVersion, AppVersion: version.Version,
	}, &hello); err != nil {
		return err
	}
	return verifyHelperHello(hello)
}

type helperError struct {
	Code    string
	Message string
}

func (e *helperError) Error() string { return "net-helper " + e.Code + ": " + e.Message }

type helperCapture struct {
	control      *helperRPC
	conduit      *netconduit.Conn
	name         string
	protocol     string
	accessGrants []helperapi.AccessGrantRouteResult
	once         sync.Once
}

func createHelperCapture(ctx context.Context, settings Settings, vip string, prefixes []string,
	plans []helperapi.AccessGrantRoutePlan) (*helperCapture, error) {
	control, err := dialHelper(settings.HelperSocket, settings.HelperToken)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*helperCapture, error) {
		control.close()
		return nil, err
	}
	var hello helperapi.HelloResult
	if err := control.call(ctx, "hello", helperapi.HelloParams{
		ProtocolVersion: helperapi.ProtocolVersion, AppVersion: version.Version,
	}, &hello); err != nil {
		return fail(err)
	}
	if err := verifyHelperHello(hello); err != nil {
		return fail(err)
	}
	request := helperapi.StartRequest{
		VirtualIP: vip, Routes: prefixes, TunName: settings.TunName, MTU: settings.MTU,
		AccessGrants: plans,
	}
	var started helperapi.StartResult
	if err := control.call(ctx, "start", request, &started); err != nil {
		return fail(err)
	}
	if started.Token == "" || started.Conduit == "" || started.Interface == "" {
		stopHelper(control)
		return fail(errors.New("engine: net-helper returned an incomplete start response"))
	}
	if err := validateAccessGrantResults(plans, started.AccessGrants, true); err != nil {
		stopHelper(control)
		return fail(err)
	}
	conduit, err := netconduit.Dial(started.Conduit, started.Token, 5*time.Second)
	if err != nil {
		stopHelper(control)
		return fail(err)
	}
	return &helperCapture{
		control: control, conduit: conduit, name: started.Interface,
		protocol: hello.ProtocolVersion, accessGrants: started.AccessGrants,
	}, nil
}

func hasCapability(capabilities []string, want string) bool {
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}

// updateAccessGrantRoutes replaces the helper's per-access-grant routes. The
// helper is authoritative for the final access address; this method is only
// reachable after a protocol 1.2 + access-grant-routes-v1 negotiation.
func (c *helperCapture) updateAccessGrantRoutes(ctx context.Context, plans []helperapi.AccessGrantRoutePlan) ([]helperapi.AccessGrantRouteResult, error) {
	var result helperapi.UpdateAccessGrantRoutesResult
	if err := c.control.call(ctx, "update_access_grant_routes", helperapi.UpdateAccessGrantRoutesParams{AccessGrants: plans}, &result); err != nil {
		return nil, err
	}
	if err := validateAccessGrantResults(plans, result.AccessGrants, true); err != nil {
		return nil, err
	}
	c.accessGrants = result.AccessGrants
	return result.AccessGrants, nil
}

func stopHelper(control *helperRPC) {
	if control == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = control.call(ctx, "stop", nil, nil)
}

func (c *helperCapture) Name() string { return c.name }

func (c *helperCapture) Read(p []byte) (int, error) {
	packet, err := c.conduit.ReadPacket()
	if err != nil {
		return 0, err
	}
	if len(packet) > len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, packet), nil
}

func (c *helperCapture) Write(p []byte) (int, error) {
	if err := c.conduit.WritePacket(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *helperCapture) Close() error {
	var err error
	c.once.Do(func() {
		if c.conduit != nil {
			err = c.conduit.Close()
		}
		stopHelper(c.control)
		c.control.close()
	})
	return err
}
