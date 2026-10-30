// Package rpc defines the control-channel frame format between the Electron
// main process and the Go engine: a 4-byte big-endian length prefix followed
// by a JSON body, with a 1 MiB frame limit.
//
// Requests and responses carry a numeric id; events do not. Message shapes:
//
//	{"id":1,"method":"hello","params":{...}}
//	{"id":1,"result":{...}} or {"id":1,"error":{"code":"...","message":"..."}}
//	{"event":"status.changed","data":{...}}
package rpc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// ProtocolVersion is the control-channel protocol version, checked during the hello handshake.
	ProtocolVersion = "1.1"
	// MaxFrameSize is the maximum frame size.
	MaxFrameSize = 1 << 20
)

var (
	ErrFrameTooLarge  = errors.New("rpc: frame too large")
	ErrFrameTruncated = errors.New("rpc: truncated frame")
	ErrInvalidMessage = errors.New("rpc: invalid message")
)

// Kind distinguishes control-channel message types.
type Kind int

const (
	KindRequest Kind = iota + 1
	KindResponse
	KindEvent
)

// Error is the structured error carried in a response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Message is a parsed control-channel message; the populated fields depend on Kind.
type Message struct {
	Kind   Kind
	ID     uint64
	Method string
	Params json.RawMessage
	Result json.RawMessage
	Error  *Error
	Event  string
	Data   json.RawMessage
}

type envelope struct {
	ID     *uint64         `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
	Event  string          `json:"event,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// Reader reads frames from the underlying connection. Timeouts are governed by
// the net.Conn deadline and timeout errors are returned as-is, never mapped to
// truncation errors.
type Reader struct {
	r io.Reader
}

func NewReader(r io.Reader) *Reader {
	return &Reader{r: r}
}

// Read reads and validates one frame. A clean close (EOF before the first byte) returns io.EOF.
func (r *Reader) Read() (Message, error) {
	body, err := readBody(r.r)
	if err != nil {
		return Message{}, err
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return Message{}, fmt.Errorf("%w: %v", ErrInvalidMessage, err)
	}
	return classify(env)
}

// Writer serializes concurrent writes so frame boundaries are never interleaved.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w}
}

func (w *Writer) WriteRequest(id uint64, method string, params any) error {
	if id == 0 || method == "" {
		return fmt.Errorf("%w: request requires id and method", ErrInvalidMessage)
	}
	return w.write(requestWire{ID: id, Method: method, Params: params})
}

func (w *Writer) WriteResponse(id uint64, result any) error {
	if id == 0 {
		return fmt.Errorf("%w: response requires id", ErrInvalidMessage)
	}
	return w.write(responseWire{ID: id, Result: result})
}

func (w *Writer) WriteError(id uint64, code, message string) error {
	if id == 0 || code == "" {
		return fmt.Errorf("%w: error response requires id and code", ErrInvalidMessage)
	}
	return w.write(errorWire{ID: id, Error: Error{Code: code, Message: message}})
}

func (w *Writer) WriteEvent(event string, data any) error {
	if event == "" {
		return fmt.Errorf("%w: event requires name", ErrInvalidMessage)
	}
	return w.write(eventWire{Event: event, Data: data})
}

func (w *Writer) write(v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("rpc: marshal: %w", err)
	}
	if len(body) > MaxFrameSize {
		return ErrFrameTooLarge
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := writeFull(w.w, hdr[:]); err != nil {
		return err
	}
	return writeFull(w.w, body)
}

type requestWire struct {
	ID     uint64 `json:"id"`
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

type responseWire struct {
	ID     uint64 `json:"id"`
	Result any    `json:"result"`
}

type errorWire struct {
	ID    uint64 `json:"id"`
	Error Error  `json:"error"`
}

type eventWire struct {
	Event string `json:"event"`
	Data  any    `json:"data,omitempty"`
}

func classify(env envelope) (Message, error) {
	switch {
	case env.Event != "":
		if env.ID != nil || env.Method != "" || len(env.Params) > 0 || len(env.Result) > 0 || env.Error != nil {
			return Message{}, fmt.Errorf("%w: event carries request/response fields", ErrInvalidMessage)
		}
		return Message{Kind: KindEvent, Event: env.Event, Data: env.Data}, nil
	case env.Method != "":
		if env.ID == nil || *env.ID == 0 {
			return Message{}, fmt.Errorf("%w: request requires id", ErrInvalidMessage)
		}
		if len(env.Result) > 0 || env.Error != nil || env.Event != "" || len(env.Data) > 0 {
			return Message{}, fmt.Errorf("%w: request carries response/event fields", ErrInvalidMessage)
		}
		return Message{Kind: KindRequest, ID: *env.ID, Method: env.Method, Params: env.Params}, nil
	case env.ID != nil:
		if *env.ID == 0 {
			return Message{}, fmt.Errorf("%w: response requires non-zero id", ErrInvalidMessage)
		}
		if env.Method != "" || env.Event != "" || len(env.Params) > 0 || len(env.Data) > 0 {
			return Message{}, fmt.Errorf("%w: response carries request/event fields", ErrInvalidMessage)
		}
		hasResult := env.Result != nil
		if hasResult == (env.Error != nil) {
			return Message{}, fmt.Errorf("%w: response requires exactly one of result/error", ErrInvalidMessage)
		}
		if env.Error != nil && env.Error.Code == "" {
			return Message{}, fmt.Errorf("%w: error requires code", ErrInvalidMessage)
		}
		return Message{Kind: KindResponse, ID: *env.ID, Result: env.Result, Error: env.Error}, nil
	default:
		return Message{}, fmt.Errorf("%w: unknown message shape", ErrInvalidMessage)
	}
}

func readBody(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrFrameTruncated
		}
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, fmt.Errorf("%w: empty frame", ErrInvalidMessage)
	}
	if n > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return nil, ErrFrameTruncated
		}
		return nil, err
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("%w: invalid JSON", ErrInvalidMessage)
	}
	return body, nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
