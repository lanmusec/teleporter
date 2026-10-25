//go:build darwin

package helper

import (
	"bytes"
	"net"
	"os"
	"testing"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

type fakeDevice struct {
	readPacket []byte
	writes     [][]byte
	writeOff   []int
	closed     bool
	readOff    int
}

func (f *fakeDevice) File() *os.File             { return nil }
func (f *fakeDevice) MTU() (int, error)          { return 1350, nil }
func (f *fakeDevice) Name() (string, error)      { return "utun9", nil }
func (f *fakeDevice) Events() <-chan wgtun.Event { return nil }
func (f *fakeDevice) BatchSize() int             { return 1 }
func (f *fakeDevice) Close() error               { f.closed = true; return nil }
func (f *fakeDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	f.readOff = offset
	if len(f.readPacket) > len(bufs[0])-offset {
		return 0, os.ErrInvalid
	}
	copy(bufs[0][offset:], f.readPacket)
	sizes[0] = len(f.readPacket)
	return 1, nil
}
func (f *fakeDevice) Write(bufs [][]byte, offset int) (int, error) {
	f.writes = append(f.writes, append([]byte(nil), bufs[0]...))
	f.writeOff = append(f.writeOff, offset)
	return 1, nil
}

func TestDarwinCaptureFraming(t *testing.T) {
	packet := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}
	dev := &fakeDevice{readPacket: packet}
	c := &capture{dev: dev, name: "utun9", read: make([]byte, tunPacketOffset+65535)}
	out := make([]byte, 64)
	n, err := c.Read(out)
	if err != nil || n != len(packet) || !bytes.Equal(out[:n], packet) {
		t.Fatalf("Read = %d, %v, %x", n, err, out[:n])
	}
	if dev.readOff != tunPacketOffset {
		t.Fatalf("read offset = %d", dev.readOff)
	}
	n, err = c.Write(packet)
	if err != nil || n != len(packet) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if len(dev.writes) != 1 || dev.writeOff[0] != tunPacketOffset {
		t.Fatalf("writes = %d offsets = %v", len(dev.writes), dev.writeOff)
	}
	if !bytes.Equal(dev.writes[0][tunPacketOffset:], packet) {
		t.Fatalf("written packet = %x", dev.writes[0][tunPacketOffset:])
	}
}

func TestDarwinBuildTagsUseUtun(t *testing.T) {
	// Keeps the build-tag path visible to `go test` on macOS and documents that
	// this backend is not the Linux raw-TUN implementation.
	if !validIfaceName("utun9") {
		t.Fatal("utun9 should be a valid interface name")
	}
	var _ net.Conn
}
