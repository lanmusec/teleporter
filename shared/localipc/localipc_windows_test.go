//go:build windows

package localipc

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func TestDialNamedPipe(t *testing.T) {
	endpoint := fmt.Sprintf(`\\.\pipe\tporter-localipc-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := winio.ListenPipe(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("ok"))
	}()
	conn, err := Dial(endpoint, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 2)
	if _, err := conn.Read(buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ok" {
		t.Fatalf("read %q", buf)
	}
}

func TestDialRejectsNonPipeEndpoint(t *testing.T) {
	if _, err := Dial(`C:\temp\control.sock`, time.Second); err == nil {
		t.Fatal("non-pipe endpoint accepted")
	}
}
