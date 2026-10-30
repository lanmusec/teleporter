// Package control implements the UDS/named-pipe JSON-RPC control channel
// between the Electron main process and the Go engine. Data traffic never
// flows over this channel.
package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"

	"github.com/lanmusec/teleporter/porter/engine/device"
	"github.com/lanmusec/teleporter/porter/engine/engine"
	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/shared/devicecred"
)

type Server struct {
	engine  *engine.Engine
	log     *slog.Logger
	version string
}

func New(eng *engine.Engine, log *slog.Logger, appVersion string) (*Server, error) {
	if eng == nil || log == nil {
		return nil, errors.New("control: engine and logger are required")
	}
	return &Server{engine: eng, log: log, version: appVersion}, nil
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	return s.ServeConn(ctx, conn)
}

type engineEvent struct {
	name string
	data any
}

// eventQueueSize bounds the event backlog; events are dropped when the queue is
// full so the control plane never blocks the data plane.
const eventQueueSize = 256

func (s *Server) writeEvents(ctx context.Context, writer *rpc.Writer, events <-chan engineEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if err := writer.WriteEvent(ev.name, ev.data); err != nil {
				s.log.Debug("control event write failed", "event", ev.name, "err", err)
				return
			}
		}
	}
}

func (s *Server) ServeConn(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	writer := rpc.NewWriter(conn)
	reader := rpc.NewReader(conn)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan engineEvent, eventQueueSize)
	go s.writeEvents(ctx, writer, events)
	s.engine.SetEmitter(func(event string, data any) {
		select {
		case events <- engineEvent{name: event, data: data}:
		default:
		}
	})
	defer s.engine.SetEmitter(nil)

	helloCh := make(chan struct{})
	var helloOnce sync.Once
	go s.trafficLoop(ctx, helloCh, writer)

	helloDone := false
	for {
		msg, err := reader.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			s.log.Debug("control read failed", "err", err)
			return err
		}
		if msg.Kind != rpc.KindRequest {
			_ = writer.WriteError(msg.ID, "invalid_message", "expected request")
			continue
		}
		if msg.Method == "hello" {
			result, rerr := s.handleHello(msg.Params)
			if rerr != nil {
				_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
				continue
			}
			helloDone = true
			helloOnce.Do(func() { close(helloCh) })
			_ = writer.WriteResponse(msg.ID, result)
			continue
		}
		if !helloDone {
			_ = writer.WriteError(msg.ID, "not_ready", "hello must be the first request")
			continue
		}
		result, rerr, shutdown := s.dispatch(ctx, msg.Method, msg.Params)
		if rerr != nil {
			_ = writer.WriteError(msg.ID, rerr.Code, rerr.Message)
		} else {
			_ = writer.WriteResponse(msg.ID, result)
		}
		if shutdown {
			return nil
		}
	}
}

func (s *Server) trafficLoop(ctx context.Context, hello <-chan struct{}, writer *rpc.Writer) {
	select {
	case <-ctx.Done():
		return
	case <-hello:
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var lastUp, lastDown uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			up, down := s.engine.Traffic()
			_ = writer.WriteEvent("traffic", map[string]uint64{
				"up":         up - lastUp,
				"down":       down - lastDown,
				"total_up":   up,
				"total_down": down,
			})
			lastUp, lastDown = up, down
		}
	}
}

type helloParams struct {
	ProtocolVersion string `json:"protocol_version"`
	AppVersion      string `json:"app_version"`
	Nonce           string `json:"nonce"`
}

func (s *Server) handleHello(raw json.RawMessage) (any, *rpc.Error) {
	var p helloParams
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}
		}
	}
	if p.ProtocolVersion != rpc.ProtocolVersion {
		return nil, &rpc.Error{Code: "version_mismatch",
			Message: fmt.Sprintf("engine control protocol %s, app sent %s", rpc.ProtocolVersion, p.ProtocolVersion)}
	}
	return map[string]any{
		"protocol_version": rpc.ProtocolVersion,
		"app_version":      s.version,
		"state":            s.engine.Status().State,
	}, nil
}

type unlockParams struct {
	Center     string `json:"center"`
	DeviceKey  string `json:"device_key"`
	Credential string `json:"credential"`
}

type enrollParams struct {
	Center     string `json:"center"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	DeviceName string `json:"device_name"`
	Platform   string `json:"platform"`
	DeviceKey  string `json:"device_key"`
}

func (s *Server) dispatch(ctx context.Context, method string, raw json.RawMessage) (any, *rpc.Error, bool) {
	switch method {
	case "unlock":
		var p unlockParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}, false
		}
		priv, err := decodeKey(p.DeviceKey)
		if err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}, false
		}
		credB, err := base64.StdEncoding.DecodeString(p.Credential)
		if err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: "credential must be base64"}, false
		}
		cred, err := devicecred.Decode(credB)
		if err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}, false
		}
		rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		res, err := s.engine.Unlock(rctx, engine.UnlockParams{Center: p.Center, DeviceKey: priv, Credential: cred})
		if err != nil {
			return nil, toRPCError(err), false
		}
		return res, nil, false

	case "enroll":
		var p enrollParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}, false
		}
		return s.enroll(ctx, p)

	case "refresh":
		rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		st, err := s.engine.Refresh(rctx)
		if err != nil {
			return nil, toRPCError(err), false
		}
		return st, nil, false

	case "lock":
		return s.engine.Lock(), nil, false

	case "status":
		return s.engine.Status(), nil, false

	case "shutdown":
		s.engine.Shutdown()
		return map[string]bool{"ok": true}, nil, true

	default:
		return nil, &rpc.Error{Code: "unknown_method", Message: "unknown method " + method}, false
	}
}

func (s *Server) enroll(ctx context.Context, p enrollParams) (any, *rpc.Error, bool) {
	priv, err := decodeKey(p.DeviceKey)
	if err != nil {
		return nil, &rpc.Error{Code: "invalid_params", Message: err.Error()}, false
	}
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	res, err := s.engine.Enroll(rctx, engine.EnrollParams{
		Center: p.Center, Username: p.Username, Password: p.Password,
		DeviceName: p.DeviceName, Platform: p.Platform, DeviceKey: priv,
	})
	if err != nil {
		return nil, toRPCError(err), false
	}
	return res, nil, false
}

func decodeKey(s string) (crypto.PrivKey, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("device_key must be base64")
	}
	priv, err := device.Unmarshal(b)
	if err != nil {
		return nil, err
	}
	return priv, nil
}

func toRPCError(err error) *rpc.Error {
	var ee *engine.Error
	if errors.As(err, &ee) {
		return &rpc.Error{Code: ee.Code, Message: ee.Message}
	}
	return &rpc.Error{Code: "internal", Message: err.Error()}
}
