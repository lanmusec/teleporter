//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
)

const windowsServiceName = "TporterNetHelper"

// runPlatformService runs the helper under the Windows Service Control
// Manager when the process was started by the SCM. run is started on service
// start and must return after ctx is canceled.
func runPlatformService(run func(context.Context) error) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false, nil
	}
	handler := &serviceHandler{run: run}
	err = svc.Run(windowsServiceName, handler)
	return true, err
}

type serviceHandler struct {
	run func(context.Context) error
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- h.run(ctx) }()

	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-errCh:
			changes <- svc.Status{State: svc.Stopped}
			if err != nil && !errors.Is(err, net.ErrClosed) {
				return true, 1
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-errCh:
					changes <- svc.Status{State: svc.Stopped}
					if err != nil && !errors.Is(err, net.ErrClosed) {
						return true, 1
					}
					return false, 0
				case <-time.After(30 * time.Second):
					// The helper restores network state on shutdown. If that
					// exceeds the SCM stop timeout, exit and let journal
					// recovery finish on the next start.
					os.Exit(0)
				}
			}
		}
	}
}
