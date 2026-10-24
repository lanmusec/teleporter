//go:build darwin

package platform

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/model"
)

type scriptedRunner struct {
	calls   [][]string
	outputs map[string]string
}

func (r *scriptedRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	return []byte(r.outputs[strings.Join(call, " ")]), nil
}

func (r *scriptedRunner) called(want ...string) bool {
	for _, call := range r.calls {
		if strings.Join(call, " ") == strings.Join(want, " ") {
			return true
		}
	}
	return false
}

const darwinUTUNRouteTable = `Destination        Gateway            Flags               Netif Expire
default            192.168.43.1       UGScg                 en0
198.18.0.1         198.18.0.1         UH                  utun4
`

func TestDarwinConfigureDeviceAddsFakePoolRoute(t *testing.T) {
	runner := &scriptedRunner{outputs: map[string]string{
		darwinNetstat + " -rn -f inet": darwinUTUNRouteTable,
	}}
	ops := &darwinOps{runner: runner}

	if err := ops.configureDevice(context.Background(), "utun4"); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if !runner.called(darwinIfconfig, "utun4", "inet", "198.18.0.1", "198.18.0.1", "netmask", "255.255.0.0", "up") {
		t.Fatalf("missing ifconfig call: %v", runner.calls)
	}
	if !runner.called(darwinRoute, "-n", "add", "-net", "198.18.0.0/16", "-interface", "utun4") {
		t.Fatalf("missing fake-IP route: %v", runner.calls)
	}
}

func TestDarwinConfigureDeviceKeepsOwnFakePoolRoute(t *testing.T) {
	runner := &scriptedRunner{outputs: map[string]string{
		darwinNetstat + " -rn -f inet": darwinUTUNRouteTable +
			"198.18            198.18.0.1         UGSc                utun4\n",
	}}
	ops := &darwinOps{runner: runner}

	if err := ops.configureDevice(context.Background(), "utun4"); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if runner.called(darwinRoute, "-n", "add", "-net", "198.18.0.0/16", "-interface", "utun4") {
		t.Fatalf("fake-IP route should not be added twice: %v", runner.calls)
	}
}

func TestDarwinConfigureDeviceRejectsForeignFakePoolRoute(t *testing.T) {
	runner := &scriptedRunner{outputs: map[string]string{
		darwinNetstat + " -rn -f inet": darwinUTUNRouteTable +
			"198.18            198.18.0.1         UGSc                utun9\n",
	}}
	ops := &darwinOps{runner: runner}

	err := ops.configureDevice(context.Background(), "utun4")
	var modelErr *model.Error
	if !errors.As(err, &modelErr) || modelErr.Code != "route_conflict" {
		t.Fatalf("error = %v, want route_conflict", err)
	}
	if !strings.Contains(modelErr.Message, "utun9") {
		t.Fatalf("message = %q, want offending interface", modelErr.Message)
	}
}
