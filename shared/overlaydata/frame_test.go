package overlaydata

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func validPacket(t *testing.T, payload string) []byte {
	t.Helper()
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = 17 // UDP
	copy(p[12:16], []byte{10, 240, 0, 1})
	copy(p[16:20], []byte{10, 241, 2, 80})
	copy(p[20:], payload)
	return p
}

func TestWriteReadFrame(t *testing.T) {
	for _, payload := range []string{"", "hello", string(bytes.Repeat([]byte("x"), 1300))} {
		packet := validPacket(t, payload)
		var buf bytes.Buffer
		if err := WriteFrame(&buf, packet); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
		if buf.Len() != 6+len(packet) {
			t.Fatalf("frame length = %d, want %d", buf.Len(), 6+len(packet))
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		if !bytes.Equal(got, packet) {
			t.Fatal("round-trip packet mismatch")
		}
		if buf.Len() != 0 {
			t.Fatalf("trailing bytes: %d", buf.Len())
		}
	}
}

func TestReadFrameRejectsBadInput(t *testing.T) {
	packet := validPacket(t, "x")
	makeFrame := func(bodyLen uint32, version, typ byte, payload []byte) []byte {
		var b bytes.Buffer
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], bodyLen)
		b.Write(hdr[:])
		b.WriteByte(version)
		b.WriteByte(typ)
		b.Write(payload)
		return b.Bytes()
	}

	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"short header", []byte{0, 0, 0}, ErrShortFrame},
		{"zero body", makeFrame(0, Version, TypeIPv4, nil), ErrBadLength},
		{"oversized body", makeFrame(MaxBody+1, Version, TypeIPv4, nil), ErrBadLength},
		{"bad version", makeFrame(uint32(len(packet)+2), 2, TypeIPv4, packet), ErrBadVersion},
		{"bad type", makeFrame(uint32(len(packet)+2), Version, 9, packet), ErrBadType},
		{"truncated packet", makeFrame(uint32(len(packet)+2), Version, TypeIPv4, packet[:len(packet)-1]), ErrShortFrame},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tt.data))
			if !errors.Is(err, tt.want) {
				t.Fatalf("ReadFrame error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestValidateIPv4(t *testing.T) {
	packet := validPacket(t, "payload")
	if err := ValidateIPv4(packet); err != nil {
		t.Fatalf("valid packet rejected: %v", err)
	}
	cases := map[string][]byte{}
	short := append([]byte(nil), packet...)
	short = short[:20]
	cases["missing payload"] = short
	wrongTotal := append([]byte(nil), packet...)
	binary.BigEndian.PutUint16(wrongTotal[2:4], uint16(len(packet)+1))
	cases["wrong total"] = wrongTotal
	fragmented := append([]byte(nil), packet...)
	fragmented[6] = 0x20
	cases["fragment"] = fragmented
	badIHL := append([]byte(nil), packet...)
	badIHL[0] = 0x44
	cases["short IHL"] = badIHL
	for name, p := range cases {
		if err := ValidateIPv4(p); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ReadFrame(bytes.NewReader(data))
	})
}
