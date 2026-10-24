package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/shared/proxyproto"
)

type requestInfo struct {
	cmd    byte
	target Target
}

func readTargetFrom(t *testing.T, r io.Reader) Target {
	t.Helper()
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		t.Fatal(err)
	}
	target, err := readTarget(r, atyp[0])
	if err != nil {
		t.Fatal(err)
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		t.Fatal(err)
	}
	target.Port = binary.BigEndian.Uint16(port[:])
	return target
}

func writeReplyForTest(t *testing.T, w io.Writer, rep byte, addr netip.AddrPort) {
	t.Helper()
	buf := []byte{proxyproto.SOCKS5Version, rep, 0}
	if !addr.IsValid() || addr.Port() == 0 {
		buf = append(buf, proxyproto.SOCKS5AtypIPv4, 0, 0, 0, 0, 0, 0)
	} else {
		var err error
		buf, err = appendTarget(buf, TargetIP(addr.Addr(), addr.Port()))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Write(buf); err != nil {
		t.Fatal(err)
	}
}

func startTCPServer(t *testing.T, rep byte, handler func(net.Conn, requestInfo)) (netip.AddrPort, <-chan requestInfo, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reqs := make(chan requestInfo, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var greet [3]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil {
			return
		}
		if greet != [3]byte{5, 1, 0} {
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			return
		}
		var hdr [3]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		target := readTargetFrom(t, conn)
		req := requestInfo{cmd: hdr[1], target: target}
		reqs <- req
		if rep != proxyproto.SOCKS5RepSuccess {
			writeReplyForTest(t, conn, rep, netip.AddrPort{})
			return
		}
		if handler != nil {
			handler(conn, req)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	return addr, reqs, func() { _ = ln.Close() }
}

func echoHandler(t *testing.T, conn net.Conn, _ requestInfo) {
	t.Helper()
	writeReplyForTest(t, conn, proxyproto.SOCKS5RepSuccess, netip.MustParseAddrPort("127.0.0.1:1"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}
	_, _ = conn.Write([]byte("pong"))
}

func TestDialContextAndEcho(t *testing.T) {
	addr, reqs, done := startTCPServer(t, proxyproto.SOCKS5RepSuccess, func(c net.Conn, req requestInfo) { echoHandler(t, c, req) })
	defer done()
	client, err := NewClient(addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.DialContext(context.Background(), TargetIP(netip.MustParseAddr("10.10.1.5"), 443))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case req := <-reqs:
		if req.cmd != proxyproto.SOCKS5CmdConnect || req.target.Host != "10.10.1.5" || req.target.Port != 443 {
			t.Fatalf("request = %+v", req)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive request")
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestDialContextDomain(t *testing.T) {
	addr, reqs, done := startTCPServer(t, proxyproto.SOCKS5RepSuccess, func(c net.Conn, req requestInfo) { echoHandler(t, c, req) })
	defer done()
	client, _ := NewClient(addr, nil)
	conn, err := client.DialContext(context.Background(), Target{Host: "app.corp.lan", Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	req := <-reqs
	if req.target.Host != "app.corp.lan" || req.target.Port != 8080 {
		t.Fatalf("target = %+v", req.target)
	}
}

func TestDialContextReplyError(t *testing.T) {
	addr, _, done := startTCPServer(t, proxyproto.SOCKS5RepConnectionRefused, nil)
	defer done()
	client, _ := NewClient(addr, nil)
	_, err := client.DialContext(context.Background(), TargetIP(netip.MustParseAddr("10.10.1.5"), 22))
	var re *ReplyError
	if !errors.As(err, &re) || re.Code != proxyproto.SOCKS5RepConnectionRefused {
		t.Fatalf("error = %v", err)
	}
}

func TestNewClientRequiresLoopback(t *testing.T) {
	if _, err := NewClient(netip.MustParseAddrPort("10.0.0.1:1080"), nil); err == nil {
		t.Fatal("non-loopback proxy should be rejected")
	}
}

func TestAssociateUDP(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	relay := udp.LocalAddr().(*net.UDPAddr).AddrPort()

	received := make(chan requestInfo, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = udp.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, addr, err := udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		rd := bytes.NewReader(buf[3:n])
		var atyp [1]byte
		_, _ = io.ReadFull(rd, atyp[:])
		target, err := readTarget(rd, atyp[0])
		if err != nil {
			return
		}
		var port [2]byte
		_, _ = io.ReadFull(rd, port[:])
		target.Port = binary.BigEndian.Uint16(port[:])
		data, _ := io.ReadAll(rd)
		received <- requestInfo{target: target}
		_ = data
		reply := []byte{0, 0, 0}
		reply, _ = appendTarget(reply, Target{Host: "10.10.1.9", Port: 5353})
		reply = append(reply, []byte("pong")...)
		_, _ = udp.WriteToUDPAddrPort(reply, addr)
	}()

	addr, reqs, done := startTCPServer(t, proxyproto.SOCKS5RepSuccess, func(conn net.Conn, req requestInfo) {
		if req.cmd != proxyproto.SOCKS5CmdUDPAssociate {
			t.Errorf("cmd = %d", req.cmd)
			return
		}
		writeReplyForTest(t, conn, proxyproto.SOCKS5RepSuccess, relay)
		_, _ = io.Copy(io.Discard, conn)
	})
	defer done()
	client, _ := NewClient(addr, nil)
	assoc, err := client.Associate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()
	if err := assoc.Send(context.Background(), TargetIP(netip.MustParseAddr("10.10.1.5"), 53), []byte("ping")); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-received:
		if req.target.Host != "10.10.1.5" || req.target.Port != 53 {
			t.Fatalf("udp target = %+v", req.target)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("udp relay did not receive packet")
	}
	buf := make([]byte, 2048)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	target, n, err := assoc.Receive(ctx, buf)
	if err != nil {
		t.Fatal(err)
	}
	if target.Host != "10.10.1.9" || target.Port != 5353 || string(buf[:n]) != "pong" {
		t.Fatalf("reply target=%+v payload=%q", target, buf[:n])
	}
	<-reqs
}

func TestTargetValidation(t *testing.T) {
	for _, target := range []Target{
		{Host: "", Port: 80},
		{Host: "app.corp", Port: 0},
		{Host: "bad:host", Port: 80},
		{Host: "bad name", Port: 80},
	} {
		if err := target.Validate(); err == nil {
			t.Errorf("target %+v should be invalid", target)
		}
	}
	if _, err := TargetDomain("APP.CORP.", 443); err != nil {
		t.Fatal(err)
	}
}
