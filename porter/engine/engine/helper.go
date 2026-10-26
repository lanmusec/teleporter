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
	"github.com/lanmusec/teleporter/shared/netconduit"
	"github.com/lanmusec/teleporter/shared/version"
)

const helperCallTimeout = 20 * time.Second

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
	conn, err := net.DialTimeout("unix", endpoint, 5*time.Second)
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

type helperError struct {
	Code    string
	Message string
}

func (e *helperError) Error() string { return "net-helper " + e.Code + ": " + e.Message }

func isProtocolMismatch(err error) bool {
	var helperErr *helperError
	return errors.As(err, &helperErr) && helperErr.Code == "protocol_mismatch"
}

type helperCapture struct {
	control  *helperRPC
	conduit  *netconduit.Conn
	name     string
	protocol string
	// targetRoutes is true when the helper negotiated 1.1 and advertised
	// target-routes-v1. Legacy helpers only receive base prefix routes.
	targetRoutes bool
	targets      []helperapi.TargetRouteResult
	once         sync.Once
}

func createHelperCapture(ctx context.Context, settings Settings, vip string, prefixes []string,
	plans []helperapi.TargetRoutePlan) (*helperCapture, error) {
	control, err := dialHelper(settings.HelperSocket, settings.HelperToken)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*helperCapture, error) {
		control.close()
		return nil, err
	}
	var hello helperapi.HelloResult
	err = control.call(ctx, "hello", helperapi.HelloParams{
		ProtocolVersion: helperapi.ProtocolVersion, AppVersion: version.Version,
	}, &hello)
	if isProtocolMismatch(err) {
		// A helper predating protocol 1.1 rejects the newer hello and closes the
		// control connection. Reconnect and negotiate the legacy contract, which
		// never includes target route plans.
		control.close()
		control, err = dialHelper(settings.HelperSocket, settings.HelperToken)
		if err != nil {
			return nil, err
		}
		hello = helperapi.HelloResult{}
		err = control.call(ctx, "hello", helperapi.HelloParams{
			ProtocolVersion: helperapi.LegacyProtocolVersion, AppVersion: version.Version,
		}, &hello)
	}
	if err != nil {
		return fail(err)
	}
	switch hello.ProtocolVersion {
	case helperapi.ProtocolVersion, helperapi.LegacyProtocolVersion:
	default:
		return fail(fmt.Errorf("engine: unsupported net-helper protocol %q", hello.ProtocolVersion))
	}
	targetRoutes := hello.ProtocolVersion == helperapi.ProtocolVersion && hasCapability(hello.Capabilities, helperapi.CapabilityTargetRoutesV1)
	request := helperapi.StartRequest{
		VirtualIP: vip, Routes: prefixes, TunName: settings.TunName, MTU: settings.MTU,
	}
	if targetRoutes {
		request.Targets = plans
	}
	var started helperapi.StartResult
	if err := control.call(ctx, "start", request, &started); err != nil {
		return fail(err)
	}
	if started.Token == "" || started.Conduit == "" || started.Interface == "" {
		stopHelper(control)
		return fail(errors.New("engine: net-helper returned an incomplete start response"))
	}
	if targetRoutes {
		if err := validateTargetResults(plans, started.Targets, true); err != nil {
			stopHelper(control)
			return fail(err)
		}
	}
	conduit, err := netconduit.Dial(started.Conduit, started.Token, 5*time.Second)
	if err != nil {
		stopHelper(control)
		return fail(err)
	}
	return &helperCapture{
		control: control, conduit: conduit, name: started.Interface,
		protocol: hello.ProtocolVersion, targetRoutes: targetRoutes, targets: started.Targets,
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

// updateTargetRoutes replaces the helper's per-target routes. The helper is
// authoritative for the final access address; this method is only called after
// a 1.1 + target-routes-v1 negotiation.
func (c *helperCapture) updateTargetRoutes(ctx context.Context, plans []helperapi.TargetRoutePlan) ([]helperapi.TargetRouteResult, error) {
	if !c.targetRoutes {
		return nil, errors.New("engine: net-helper does not support target routes")
	}
	var result helperapi.UpdateTargetRoutesResult
	if err := c.control.call(ctx, "update_target_routes", helperapi.UpdateTargetRoutesParams{Targets: plans}, &result); err != nil {
		return nil, err
	}
	if err := validateTargetResults(plans, result.Targets, true); err != nil {
		return nil, err
	}
	c.targets = result.Targets
	return result.Targets, nil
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
