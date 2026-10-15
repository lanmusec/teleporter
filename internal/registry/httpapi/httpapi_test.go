package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/njarr/overlink/internal/registry/store"
)

func TestHandler(t *testing.T) {
	st := store.NewMem()
	ctx := context.Background()
	if _, err := st.PutNode(ctx, store.Node{
		PeerID:           "peerA",
		Addrs:            []string{"/ip4/127.0.0.1/udp/14001/quic-v1"},
		ReachableSubnets: []string{"192.168.1.0/24"},
		Vnets:            []store.Vnet{{RealSubnet: "192.168.1.0/24", Cidr: "10.240.0.0/24", GatewayVIP: "10.240.0.1"}},
		LastSeen:         time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(Handler(st, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()

	get := func(path string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, m
	}

	code, body := get("/v1/healthz")
	if code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("healthz = %d %v", code, body)
	}

	code, body = get("/v1/nodes")
	if code != http.StatusOK {
		t.Fatalf("nodes status = %d", code)
	}
	nodes, _ := body["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("nodes = %v", body["nodes"])
	}

	code, body = get("/v1/routes")
	if code != http.StatusOK {
		t.Fatalf("routes status = %d", code)
	}
	routes, _ := body["routes"].([]any)
	if len(routes) != 1 {
		t.Fatalf("routes = %v", body["routes"])
	}
}
