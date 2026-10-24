package main

import (
	"testing"

	tpproto "github.com/lanmusec/teleporter/proto"
)

func joinSnapshot(vip string, routes map[string]string) *tpproto.OverlayJoinResponse {
	resp := &tpproto.OverlayJoinResponse{VirtualIp: vip}
	for prefix, gateway := range routes {
		resp.Routes = append(resp.Routes, &tpproto.OverlayRoute{
			VirtualPrefix: prefix,
			Candidates:    []*tpproto.OverlayGatewayEndpoint{{PeerId: []byte(gateway)}},
		})
	}
	return resp
}

func TestSameJoinSnapshot(t *testing.T) {
	base := joinSnapshot("10.240.0.1", map[string]string{
		"10.241.0.0/24": "gateway-b",
		"10.241.1.0/24": "gateway-c",
	})
	if !sameJoinSnapshot(base, joinSnapshot("10.240.0.1", map[string]string{
		"10.241.1.0/24": "gateway-c",
		"10.241.0.0/24": "gateway-b",
	})) {
		t.Fatal("reordered routes should be equal")
	}
	if sameJoinSnapshot(base, joinSnapshot("10.240.0.2", map[string]string{
		"10.241.0.0/24": "gateway-b",
		"10.241.1.0/24": "gateway-c",
	})) {
		t.Fatal("VIP change must require a restart")
	}
	if sameJoinSnapshot(base, joinSnapshot("10.240.0.1", map[string]string{
		"10.241.0.0/24": "gateway-b",
		"10.241.2.0/24": "gateway-c",
	})) {
		t.Fatal("route change must require a restart")
	}
	if sameJoinSnapshot(base, joinSnapshot("10.240.0.1", map[string]string{
		"10.241.0.0/24": "gateway-b",
		"10.241.1.0/24": "gateway-x",
	})) {
		t.Fatal("gateway change must require a restart")
	}
	if sameJoinSnapshot(base, joinSnapshot("10.240.0.1", map[string]string{
		"10.241.0.0/24": "gateway-b",
	})) {
		t.Fatal("route removal must require a restart")
	}
}
