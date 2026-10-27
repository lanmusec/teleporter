//go:build !windows

package main

func defaultStateDir() string        { return "/var/lib/teleporter/nethelper" }
func defaultControlEndpoint() string { return "/run/teleporter-nethelper/control.sock" }
func defaultConduitBase() string     { return "" }
