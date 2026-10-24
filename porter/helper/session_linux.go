//go:build linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	gnomeScreenSaverBus   = "org.gnome.ScreenSaver"
	gnomeScreenSaverPath  = dbus.ObjectPath("/org/gnome/ScreenSaver")
	gnomeScreenSaverIface = "org.gnome.ScreenSaver"
	gnomeActiveChanged    = gnomeScreenSaverIface + ".ActiveChanged"
)

// startSessionMonitor 监听 GNOME 锁屏/解锁，并通过 helper 事件通知 controller
// 执行恢复/重新 apply。Linux 上 Electron powerMonitor 不提供 lock-screen 事件，
// 所以锁屏处理放在 helper 内；非 GNOME 或没有 session bus 时静默重试。
func startSessionMonitor(ctx context.Context, log *slog.Logger, srv *Server) {
	go func() {
		warned := false
		for ctx.Err() == nil {
			err := watchScreenSaver(ctx, log, srv)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				if !warned {
					log.Warn("GNOME screen lock monitor unavailable", "err", err)
					warned = true
				} else {
					log.Debug("GNOME screen lock monitor reconnect failed", "err", err)
				}
			} else {
				warned = false
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}()
}

func watchScreenSaver(ctx context.Context, log *slog.Logger, srv *Server) error {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return err
	}
	defer conn.Close()

	signals := make(chan *dbus.Signal, 16)
	conn.Signal(signals)
	defer conn.RemoveSignal(signals)
	if err := conn.AddMatchSignal(
		dbus.WithMatchObjectPath(gnomeScreenSaverPath),
		dbus.WithMatchInterface(gnomeScreenSaverIface),
		dbus.WithMatchMember("ActiveChanged"),
	); err != nil {
		return err
	}

	// 补发启动时已经锁屏的状态：controller 可能是在锁屏状态下启动的。
	var active bool
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err = conn.Object(gnomeScreenSaverBus, gnomeScreenSaverPath).
		CallWithContext(callCtx, gnomeScreenSaverIface+".GetActive", 0).
		Store(&active)
	cancel()
	if err != nil {
		log.Debug("read GNOME screen saver state failed", "err", err)
	}
	locked := active
	if locked {
		log.Info("screen is locked; notifying client")
		srv.emitSessionEvent("screen.lock")
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-conn.Context().Done():
			return errors.New("session bus connection closed")
		case sig, ok := <-signals:
			if !ok {
				return errors.New("session bus signal channel closed")
			}
			if sig == nil || sig.Name != gnomeActiveChanged || len(sig.Body) != 1 {
				continue
			}
			next, ok := sig.Body[0].(bool)
			if !ok || next == locked {
				continue
			}
			locked = next
			if locked {
				log.Info("screen locked; notifying client")
				srv.emitSessionEvent("screen.lock")
			} else {
				log.Info("screen unlocked; notifying client")
				srv.emitSessionEvent("screen.unlock")
			}
		}
	}
}
