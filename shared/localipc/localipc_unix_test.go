//go:build !windows

package localipc

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestDialUnix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "localipc.sock")
	ln, err := net.Listen("unix", path)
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
	conn, err := Dial(path, time.Second)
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

func TestDialRejectsEmptyEndpoint(t *testing.T) {
	if _, err := Dial("", time.Second); err == nil {
		t.Fatal("empty endpoint accepted")
	}
}
