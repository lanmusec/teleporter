package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
)

// Target 是系统代理要写入的本机监听地址。helper 只接受 IPv4 loopback，
// 地址来自 engine 的实际监听 status，不接受渲染进程输入。
type Target struct {
	HTTPAddr  string `json:"http_addr"`
	SOCKSAddr string `json:"socks_addr"`
}

type targetPorts struct {
	HTTP  int
	SOCKS int
}

func (t Target) ports() (targetPorts, error) {
	httpPort, err := loopbackPort(t.HTTPAddr)
	if err != nil {
		return targetPorts{}, fmt.Errorf("invalid http proxy address: %w", err)
	}
	socksPort, err := loopbackPort(t.SOCKSAddr)
	if err != nil {
		return targetPorts{}, fmt.Errorf("invalid socks proxy address: %w", err)
	}
	return targetPorts{HTTP: httpPort, SOCKS: socksPort}, nil
}

func loopbackPort(addr string) (int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	if host != "127.0.0.1" {
		return 0, fmt.Errorf("host must be 127.0.0.1, got %q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	return port, nil
}

type RestoreReport struct {
	Conflicts []string `json:"conflicts,omitempty"`
}

// Backend 负责单一平台的系统代理读写。Capture 与 Apply 之间必须由
// server 先持久化 journal，保证 helper 崩溃后可以恢复。
type Backend interface {
	Name() string
	Preflight(ctx context.Context) error
	Capture(ctx context.Context) (json.RawMessage, error)
	Apply(ctx context.Context, target Target, snapshot json.RawMessage) error
	Restore(ctx context.Context, target Target, snapshot json.RawMessage) (RestoreReport, error)
}

// Reconciler 用于 macOS 等按网络服务保存代理的平台。Reconcile 只读取新服务
// 并扩展快照，ApplyAdded 在 journal 更新之后才会真正写入。
type Reconciler interface {
	Reconcile(ctx context.Context, target Target, snapshot json.RawMessage) (updated json.RawMessage, added []string, err error)
	ApplyAdded(ctx context.Context, target Target, snapshot json.RawMessage, added []string) error
}
