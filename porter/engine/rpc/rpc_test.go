package rpc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func rawFrame(body string) []byte {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(b[:4], uint32(len(body)))
	copy(b[4:], body)
	return b
}

func TestWriterReaderRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.WriteRequest(1, "hello", map[string]string{"version": ProtocolVersion}); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if err := w.WriteResponse(1, map[string]bool{"ok": true}); err != nil {
		t.Fatalf("write response: %v", err)
	}
	if err := w.WriteError(2, "not_found", "missing"); err != nil {
		t.Fatalf("write error: %v", err)
	}
	if err := w.WriteEvent("status.changed", map[string]string{"state": "connected"}); err != nil {
		t.Fatalf("write event: %v", err)
	}

	r := NewReader(iotest.OneByteReader(&buf))

	m, err := r.Read()
	if err != nil || m.Kind != KindRequest || m.ID != 1 || m.Method != "hello" || string(m.Params) != `{"version":"1.0"}` {
		t.Fatalf("request = %+v, %v", m, err)
	}
	m, err = r.Read()
	if err != nil || m.Kind != KindResponse || m.ID != 1 || string(m.Result) != `{"ok":true}` || m.Error != nil {
		t.Fatalf("response = %+v, %v", m, err)
	}
	m, err = r.Read()
	if err != nil || m.Kind != KindResponse || m.ID != 2 || m.Error == nil || m.Error.Code != "not_found" || m.Error.Message != "missing" {
		t.Fatalf("error response = %+v, %v", m, err)
	}
	m, err = r.Read()
	if err != nil || m.Kind != KindEvent || m.Event != "status.changed" || string(m.Data) != `{"state":"connected"}` {
		t.Fatalf("event = %+v, %v", m, err)
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Fatalf("trailing read = %v, want io.EOF", err)
	}
}

func TestReaderNullResult(t *testing.T) {
	r := NewReader(bytes.NewReader(rawFrame(`{"id":9,"result":null}`)))
	m, err := r.Read()
	if err != nil || m.Kind != KindResponse || m.ID != 9 || string(m.Result) != "null" || m.Error != nil {
		t.Fatalf("null result = %+v, %v", m, err)
	}
}

func TestReaderFrameErrors(t *testing.T) {
	t.Run("truncated header", func(t *testing.T) {
		r := NewReader(bytes.NewReader([]byte{0, 0}))
		if _, err := r.Read(); !errors.Is(err, ErrFrameTruncated) {
			t.Fatalf("err = %v, want ErrFrameTruncated", err)
		}
	})
	t.Run("truncated body", func(t *testing.T) {
		frame := rawFrame("1234567890")[:7]
		r := NewReader(bytes.NewReader(frame))
		if _, err := r.Read(); !errors.Is(err, ErrFrameTruncated) {
			t.Fatalf("err = %v, want ErrFrameTruncated", err)
		}
	})
	t.Run("too large", func(t *testing.T) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], MaxFrameSize+1)
		r := NewReader(bytes.NewReader(hdr[:]))
		if _, err := r.Read(); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("err = %v, want ErrFrameTooLarge", err)
		}
	})
	t.Run("empty", func(t *testing.T) {
		r := NewReader(bytes.NewReader([]byte{0, 0, 0, 0}))
		if _, err := r.Read(); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("err = %v, want ErrInvalidMessage", err)
		}
	})
	t.Run("invalid json", func(t *testing.T) {
		r := NewReader(bytes.NewReader(rawFrame("not-json")))
		if _, err := r.Read(); !errors.Is(err, ErrInvalidMessage) {
			t.Fatalf("err = %v, want ErrInvalidMessage", err)
		}
	})
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		body string
		kind Kind
		ok   bool
	}{
		{"request", `{"id":1,"method":"hello"}`, KindRequest, true},
		{"request null params", `{"id":1,"method":"hello","params":null}`, KindRequest, true},
		{"response null", `{"id":1,"result":null}`, KindResponse, true},
		{"error response", `{"id":1,"error":{"code":"x","message":"y"}}`, KindResponse, true},
		{"event", `{"event":"traffic","data":{"rx":1}}`, KindEvent, true},
		{"both result and error", `{"id":1,"result":{},"error":{"code":"x"}}`, 0, false},
		{"result missing", `{"id":1}`, 0, false},
		{"event with id", `{"id":1,"event":"x"}`, 0, false},
		{"request without id", `{"method":"x"}`, 0, false},
		{"request zero id", `{"id":0,"method":"x"}`, 0, false},
		{"error without code", `{"id":1,"error":{"message":"y"}}`, 0, false},
		{"empty object", `{}`, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewReader(bytes.NewReader(rawFrame(tc.body))).Read()
			if tc.ok {
				if err != nil || m.Kind != tc.kind {
					t.Fatalf("Read = %+v, %v; want kind %v", m, err, tc.kind)
				}
				return
			}
			if !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("Read err = %v, want ErrInvalidMessage", err)
			}
		})
	}
}

func TestWriterValidation(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.WriteRequest(0, "x", nil); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("request id 0 = %v", err)
	}
	if err := w.WriteRequest(1, "", nil); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("empty method = %v", err)
	}
	if err := w.WriteResponse(0, nil); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("response id 0 = %v", err)
	}
	if err := w.WriteError(1, "", "x"); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("empty error code = %v", err)
	}
	if err := w.WriteEvent("", nil); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("empty event = %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("invalid calls wrote %d bytes", buf.Len())
	}
}

func TestWriterConcurrentAtomicity(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	const n = 64

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := w.WriteEvent("traffic", map[string]int{"i": i}); err != nil {
				t.Errorf("write %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	r := NewReader(&buf)
	seen := make(map[int]bool, n)
	for i := 0; i < n; i++ {
		m, err := r.Read()
		if err != nil || m.Kind != KindEvent || m.Event != "traffic" {
			t.Fatalf("read %d = %+v, %v", i, m, err)
		}
		var data struct {
			I int `json:"i"`
		}
		if err := json.Unmarshal(m.Data, &data); err != nil {
			t.Fatalf("read %d data: %v", i, err)
		}
		if seen[data.I] {
			t.Fatalf("duplicate event %d", data.I)
		}
		seen[data.I] = true
	}
	if len(seen) != n {
		t.Fatalf("read %d events, want %d", len(seen), n)
	}
}

func TestReadTimeoutNotTruncation(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	if err := server.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	_, err := NewReader(server).Read()
	if err == nil {
		t.Fatal("expected timeout")
	}
	if errors.Is(err, ErrFrameTruncated) {
		t.Fatalf("timeout reported as truncation: %v", err)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want net.Error timeout", err)
	}
}
