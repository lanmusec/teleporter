//go:build !linux

package main

import (
	"context"
	"log/slog"
)

// macOS/Windows 的锁屏、休眠和注销由 Electron powerMonitor/session-end 处理，
// helper 不需要额外的平台监听。
func startSessionMonitor(context.Context, *slog.Logger, *Server) {}
