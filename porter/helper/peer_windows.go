//go:build windows

package main

import "net"

func peerUID(net.Conn) (uint32, bool) { return 0, false }
