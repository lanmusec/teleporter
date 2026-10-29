package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/overlaydata"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

type frameRead struct {
	typ  byte
	tag  [sessionauth.TagSize]byte
	body []byte
	err  error
}

func startFrameReader(r io.Reader) <-chan frameRead {
	out := make(chan frameRead, 1)
	go func() {
		typ, tag, body, err := overlaydata.ReadSessionFrame(r)
		out <- frameRead{typ: typ, tag: tag, body: body, err: err}
	}()
	return out
}

func readFrame(t *testing.T, ch <-chan frameRead) frameRead {
	t.Helper()
	select {
	case frame := <-ch:
		if frame.err != nil {
			t.Fatalf("ReadSessionFrame: %v", frame.err)
		}
		return frame
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a frame")
		return frameRead{}
	}
}

var testGatewayPeerID = func() peer.ID {
	id, err := peer.Decode(testGateway)
	if err != nil {
		panic(err)
	}
	return id
}()

func testGatewayIDNoT() peer.ID { return testGatewayPeerID }

// pipeStream adapts net.Pipe to dataStream; net.Conn has no Reset.
type pipeStream struct{ net.Conn }

func (p pipeStream) Reset() error { return p.Conn.Close() }

func testPumpAuth(tag [sessionauth.TagSize]byte, revision uint64) *proto.OverlaySessionAuthorization {
	return &proto.OverlaySessionAuthorization{
		Version:        sessionauth.Version,
		SessionTag:     append([]byte(nil), tag[:]...),
		GatewayPeerId:  []byte(testGatewayIDNoT()),
		PolicyRevision: revision,
	}
}

func testPumpIPv4(src, dst string) []byte {
	packet := make([]byte, 28)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 6
	srcAddr := netip.MustParseAddr(src).As4()
	dstAddr := netip.MustParseAddr(dst).As4()
	copy(packet[12:16], srcAddr[:])
	copy(packet[16:20], dstAddr[:])
	return packet
}

func testPumpLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestStreamConnSendsAuthThenTaggedPackets(t *testing.T) {
	tag := [sessionauth.TagSize]byte{1, 2, 3}
	auth := testPumpAuth(tag, 3)
	client, server := net.Pipe()
	defer server.Close()
	dp := &dataPlane{ctx: context.Background(), log: testPumpLogger()}

	first := startFrameReader(server)
	sc, err := newStreamConn(dp, pipeStream{client}, tag, auth)
	if err != nil {
		t.Fatalf("newStreamConn: %v", err)
	}
	defer sc.close()
	frame := readFrame(t, first)
	if frame.typ != overlaydata.TypeSessionAuth || frame.tag != tag {
		t.Fatalf("first frame = %d/%x", frame.typ, frame.tag)
	}
	decoded, err := sessionauth.Decode(frame.body)
	if err != nil || decoded.GetVersion() != sessionauth.Version {
		t.Fatalf("decode auth = %+v, %v", decoded, err)
	}

	go sc.writeLoop()
	packet := testPumpIPv4("10.240.0.9", "10.241.1.10")
	sc.queue <- packet
	frame = readFrame(t, startFrameReader(server))
	if frame.typ != overlaydata.TypeIPv4 || frame.tag != tag || !bytes.Equal(frame.body, packet) {
		t.Fatalf("packet frame = %d/%x/%d bytes", frame.typ, frame.tag, len(frame.body))
	}
}

func TestStreamConnRefreshesAuthorization(t *testing.T) {
	tag := [sessionauth.TagSize]byte{4, 5, 6}
	client, server := net.Pipe()
	defer server.Close()
	dp := &dataPlane{ctx: context.Background(), log: testPumpLogger()}
	first := startFrameReader(server)
	sc, err := newStreamConn(dp, pipeStream{client}, tag, testPumpAuth(tag, 1))
	if err != nil {
		t.Fatalf("newStreamConn: %v", err)
	}
	defer sc.close()
	_ = readFrame(t, first)
	go sc.writeLoop()

	sc.setAuth(testPumpAuth(tag, 2))
	frame := readFrame(t, startFrameReader(server))
	decoded, err := sessionauth.Decode(frame.body)
	if err != nil || decoded.GetPolicyRevision() != 2 || frame.tag != tag {
		t.Fatalf("refreshed auth = %+v, %v", decoded, err)
	}
}

type testPacketCapture struct {
	packets chan []byte
}

func (c *testPacketCapture) Read([]byte) (int, error) { return 0, io.EOF }

func (c *testPacketCapture) Write(packet []byte) (int, error) {
	c.packets <- append([]byte(nil), packet...)
	return len(packet), nil
}

func (c *testPacketCapture) Close() error { return nil }

func (c *testPacketCapture) Name() string { return "test-capture" }

func TestStreamConnDropsReturnPacketsWithWrongTag(t *testing.T) {
	tag := [sessionauth.TagSize]byte{7, 8, 9}
	client, server := net.Pipe()
	defer server.Close()
	capture := &testPacketCapture{packets: make(chan []byte, 2)}
	dp := &dataPlane{
		ctx: context.Background(), log: testPumpLogger(), cap: capture,
		vip:  netip.MustParseAddr("10.240.0.9"),
		up:   new(atomic.Uint64),
		down: new(atomic.Uint64),
	}
	first := startFrameReader(server)
	sc, err := newStreamConn(dp, pipeStream{client}, tag, testPumpAuth(tag, 1))
	if err != nil {
		t.Fatalf("newStreamConn: %v", err)
	}
	defer sc.close()
	_ = readFrame(t, first)
	go func() { _ = sc.readLoop(&gatewayStream{dp: dp}) }()

	packet := testPumpIPv4("10.241.1.10", "10.240.0.9")
	wrong := [sessionauth.TagSize]byte{9, 9, 9}
	go func() { _ = overlaydata.WriteSessionFrame(server, overlaydata.TypeIPv4, wrong, packet) }()
	select {
	case got := <-capture.packets:
		t.Fatalf("wrong-tag packet reached capture: %x", got)
	case <-time.After(150 * time.Millisecond):
	}
	go func() { _ = overlaydata.WriteSessionFrame(server, overlaydata.TypeIPv4, tag, packet) }()
	select {
	case got := <-capture.packets:
		if !bytes.Equal(got, packet) {
			t.Fatalf("capture packet = %x", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the valid return packet")
	}
}

type fakeDataStream struct {
	once   sync.Once
	closed chan struct{}
}

func (f *fakeDataStream) Read([]byte) (int, error) { return 0, io.EOF }
func (f *fakeDataStream) Write(p []byte) (int, error) {
	return len(p), nil
}
func (f *fakeDataStream) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeDataStream) Reset() error { return f.Close() }

func TestUpdateSessionAuthorizationsClosesStreamOnTagChange(t *testing.T) {
	oldTag := [sessionauth.TagSize]byte{1}
	newTag := [sessionauth.TagSize]byte{2}
	stream := &fakeDataStream{closed: make(chan struct{})}
	dp := &dataPlane{
		ctx: context.Background(), log: testPumpLogger(),
		sessionTag: oldTag,
		authorizations: map[peer.ID]*proto.OverlaySessionAuthorization{
			testGatewayIDNoT(): testPumpAuth(oldTag, 1),
		},
	}
	sc := &streamConn{
		stream: stream, tag: oldTag, done: make(chan struct{}),
		queue: make(chan []byte, 1), authCh: make(chan streamAuthFrame, 1),
	}
	gs := &gatewayStream{
		dp: dp, id: testGatewayIDNoT(), tag: oldTag, auth: testPumpAuth(oldTag, 1),
		active: sc, queue: make(chan []byte, 1), done: make(chan struct{}),
		wake: make(chan struct{}, 1),
	}
	dp.gws = map[peer.ID]*gatewayStream{gs.id: gs}

	dp.UpdateSessionAuthorizations(newTag, map[peer.ID]*proto.OverlaySessionAuthorization{
		gs.id: testPumpAuth(newTag, 2),
	})
	select {
	case <-stream.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("old-tag stream was not closed")
	}
}
