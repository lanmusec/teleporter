//go:build windows

package helper

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/lanmusec/teleporter/shared/localipc"
)

func TestPipeSecurityDescriptor(t *testing.T) {
	sddl := pipeSecurityDescriptor([]string{"S-1-5-21-1-2-3-1001"})
	for _, want := range []string{"(A;;GA;;;SY)", "(A;;GA;;;BA)", "(A;;GRGW;;;S-1-5-21-1-2-3-1001)"} {
		if !bytes.Contains([]byte(sddl), []byte(want)) {
			t.Fatalf("descriptor %q missing %q", sddl, want)
		}
	}
	if bytes.Contains([]byte(sddl), []byte(";;;IU")) {
		t.Fatalf("descriptor %q grants all interactive users", sddl)
	}
}

func TestListenControlNamedPipe(t *testing.T) {
	endpoint := fmt.Sprintf(`\\.\pipe\tporter-helper-control-test-%d`, time.Now().UnixNano())
	ln, err := ListenControl(endpoint, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			accepted <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 2)
		_, err = conn.Read(buf)
		if err == nil && string(buf) != "ok" {
			err = fmt.Errorf("read %q", buf)
		}
		accepted <- err
	}()
	conn, err := localipc.Dial(endpoint, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}
}

func TestNewConduitEndpointUnique(t *testing.T) {
	base := `\\.\pipe\tporter-helper-conduit-test`
	first, err := newConduitEndpoint(base)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newConduitEndpoint(base)
	if err != nil {
		t.Fatal(err)
	}
	if first == second || first == base || second == base {
		t.Fatalf("endpoints %q and %q are not unique", first, second)
	}
	if err := validateEndpoint(first); err != nil {
		t.Fatal(err)
	}
}

func TestValidateEndpointRejectsUnixPath(t *testing.T) {
	if err := validateEndpoint(`C:\temp\control.sock`); err == nil {
		t.Fatal("accepted a filesystem path")
	}
}
