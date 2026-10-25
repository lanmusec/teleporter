package netconduit

import (
	"bytes"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/shared/overlaydata"
)

func testIPv4(t *testing.T) []byte {
	t.Helper()
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	pkt[2] = 0
	pkt[3] = 20
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], []byte{10, 0, 0, 1})
	copy(pkt[16:20], []byte{10, 0, 0, 2})
	if err := overlaydata.ValidateIPv4(pkt); err != nil {
		t.Fatal(err)
	}
	return pkt
}

func TestHandshakeAndPackets(t *testing.T) {
	token, err := NewToken(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	var sc *Conn
	go func() {
		var err error
		sc, err = ServerHandshake(server, token, time.Second)
		done <- err
	}()
	c, err := DialPipe(client, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	pkt := testIPv4(t)
	go func() { _ = sc.WritePacket(pkt) }()
	got, err := c.ReadPacket()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pkt) {
		t.Fatalf("packet mismatch: %x", got)
	}
	go func() { _ = c.WritePacket(pkt) }()
	got, err = sc.ReadPacket()
	if err != nil || !bytes.Equal(got, pkt) {
		t.Fatalf("server packet = %x, %v", got, err)
	}
}

func TestHandshakeRejectsBadToken(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() { _, err := ServerHandshake(server, "good-token", time.Second); done <- err }()
	err := clientHandshake(client, "bad-token", time.Second)
	if err == nil {
		t.Fatal("bad token accepted")
	}
	if err := <-done; err == nil {
		t.Fatal("server accepted bad token")
	}
}

func TestValidateToken(t *testing.T) {
	for _, tok := range []string{"", strings.Repeat("a", 257), "bad\ntoken", "bad\rtoken"} {
		if err := validateToken(tok); err == nil {
			t.Fatalf("token %q accepted", tok)
		}
	}
	if err := validateToken("ok-token"); err != nil {
		t.Fatal(err)
	}
}
