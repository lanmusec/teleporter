//go:build windows

package main

import "github.com/lanmusec/teleporter/porter/nethelper/internal/winsvc"

func defaultStateDir() string        { return winsvc.DefaultStateDir() }
func defaultControlEndpoint() string { return winsvc.DefaultControlPipe() }
func defaultConduitBase() string     { return winsvc.DefaultConduitBase() }
