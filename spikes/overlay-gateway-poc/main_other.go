//go:build !linux

package main

import "fmt"

func main() {
	fmt.Println("overlay-gateway-poc is Linux-only (TUN/NAT/netns validation)")
}
