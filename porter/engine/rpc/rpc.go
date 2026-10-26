// Package rpc 定义 Electron 主进程与 Go engine 之间控制通道的帧格式：
// 4 字节大端长度前缀 + JSON body，单帧上限 1 MiB。
//
// 请求/响应带数值 id；事件不带 id。消息形状：
//
//	{"id":1,"method":"hello","params":{...}}
//	{"id":1,"result":{...}} 或 {"id":1,"error":{"code":"...","message":"..."}}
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
	// ProtocolVersion 是控制通道协议版本，hello 握手时校验。
	ProtocolVersion = "1.1"
	// MaxFrameSize 是单帧上限。
	MaxFrameSize = 1 << 20
)

var (
	ErrFrameTooLarge  = errors.New("rpc: frame too large")
	ErrFrameTruncated = errors.New("rpc: truncated frame")
	ErrInvalidMessage = errors.New("rpc: invalid message")
)

// Kind 区分控制通道消息类型。
type Kind int

const (
	KindRequest Kind = iota + 1
	KindResponse
	KindEvent
)

// Error 是响应中的结构化错误。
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

// Message 是解析后的控制通道消息；按 Kind 使用对应字段。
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

// Reader 从底层连接读取帧；超时由底层 net.Conn 的 deadline 控制，
// 超时错误原样返回，不映射为截断错误。
type Reader struct {
	r io.Reader
}

func NewReader(r io.Reader) *Reader {
	return &Reader{r: r}
}

// Read 读取并校验一帧。连接正常关闭（首字节前 EOF）返回 io.EOF。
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

// Writer 串行化并发写入，保证帧边界不被交错。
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
