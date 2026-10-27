//go:build windows

package winsvc

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/lanmusec/teleporter/porter/engine/rpc"
	"github.com/lanmusec/teleporter/shared/helperapi"
	"github.com/lanmusec/teleporter/shared/localipc"
)

// ProbeHelper performs a hello handshake over the control pipe.
func ProbeHelper(endpoint, appVersion string, timeout time.Duration) (helperapi.HelloResult, error) {
	conn, err := localipc.Dial(endpoint, timeout)
	if err != nil {
		return helperapi.HelloResult{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	writer := rpc.NewWriter(conn)
	reader := rpc.NewReader(conn)
	if err := writer.WriteRequest(1, "hello", helperapi.HelloParams{
		ProtocolVersion: helperapi.ProtocolVersion, AppVersion: appVersion,
	}); err != nil {
		return helperapi.HelloResult{}, err
	}
	for {
		msg, err := reader.Read()
		if err != nil {
			return helperapi.HelloResult{}, err
		}
		if msg.Kind != rpc.KindResponse || msg.ID != 1 {
			continue
		}
		if msg.Error != nil {
			return helperapi.HelloResult{}, fmt.Errorf("%s: %s", msg.Error.Code, msg.Error.Message)
		}
		var hello helperapi.HelloResult
		if err := json.Unmarshal(msg.Result, &hello); err != nil {
			return helperapi.HelloResult{}, err
		}
		return hello, nil
	}
}
