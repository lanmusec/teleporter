//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/winsvc"
	"github.com/lanmusec/teleporter/shared/version"
)

func runServiceCommand(args []string) error {
	fs := flag.NewFlagSet("tporter-net-helper service", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rootFlag := fs.String("root", winsvc.DefaultRoot(), "installed helper root")
	name := fs.String("service-name", winsvc.ServiceName, "Windows service name")
	logLevel := fs.String("log-level", "info", "debug|info|warn|error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	root, err := winsvc.NormalizeRoot(*rootFlag)
	if err != nil {
		return err
	}
	cfg, err := winsvc.LoadServiceConfig(root)
	if err != nil {
		return err
	}
	level, err := parseLevel(*logLevel)
	if err != nil {
		return err
	}
	logger, err := winsvc.OpenLog(root, level, cfg.AllowedSIDs)
	if err != nil {
		return err
	}
	opts := runOptions{
		stateDir: winsvc.StateDir(root), endpoint: cfg.ControlPipe, conduit: cfg.ConduitBase,
		tokenFile: winsvc.TokenFile(root), allowedSIDs: cfg.AllowedSIDs, logger: logger,
	}
	return winsvc.RunService(*name, func(ctx context.Context) error {
		return runServer(ctx, opts)
	})
}

func runInstallServiceCommand(args []string) error {
	fs := flag.NewFlagSet("tporter-net-helper install-service", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rootFlag := fs.String("root", winsvc.DefaultRoot(), "installed helper root")
	name := fs.String("service-name", winsvc.ServiceName, "Windows service name")
	sourceDir := fs.String("source-dir", "", "directory containing tporter-net-helper.exe and wintun.dll")
	controlPipe := fs.String("control-pipe", winsvc.ControlPipe, "control named pipe")
	conduitBase := fs.String("conduit-base", winsvc.ConduitBase, "conduit named pipe base")
	force := fs.Bool("force", false, "replace or remove a service not owned by this helper")
	var allowSIDs, removeSIDs []string
	fs.Func("allow-sid", "allow this user SID to use the control pipe (repeatable)", func(value string) error {
		allowSIDs = append(allowSIDs, value)
		return nil
	})
	fs.Func("remove-sid", "remove this user SID from the allowed list (repeatable)", func(value string) error {
		removeSIDs = append(removeSIDs, value)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return err
	}
	root, err := winsvc.NormalizeRoot(*rootFlag)
	if err != nil {
		return err
	}
	if err := winsvc.Install(winsvc.InstallOptions{
		Root: root, ServiceName: *name, SourceDir: *sourceDir, Version: version.Version,
		AllowedSIDs: allowSIDs, RemoveSIDs: removeSIDs,
		ControlPipe: *controlPipe, ConduitBase: *conduitBase, Force: *force,
	}); err != nil {
		return err
	}
	fmt.Printf("tporter net-helper service %s installed at %s (log: %s)\n", *name, root, winsvc.LogFile(root))
	return nil
}

func runUninstallServiceCommand(args []string) error {
	fs := flag.NewFlagSet("tporter-net-helper uninstall-service", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	rootFlag := fs.String("root", winsvc.DefaultRoot(), "installed helper root")
	name := fs.String("service-name", winsvc.ServiceName, "Windows service name")
	force := fs.Bool("force", false, "remove a service not owned by this helper")
	if err := fs.Parse(args); err != nil {
		return err
	}
	root, err := winsvc.NormalizeRoot(*rootFlag)
	if err != nil {
		return err
	}
	if err := winsvc.Uninstall(winsvc.UninstallOptions{Root: root, ServiceName: *name, Force: *force}); err != nil {
		return err
	}
	fmt.Printf("tporter net-helper service %s removed\n", *name)
	return nil
}
