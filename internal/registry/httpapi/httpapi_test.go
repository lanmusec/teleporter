package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestACLEndpoints(t *testing.T) {
	st := store.NewMem()
	srv := httptest.NewServer(Handler(st, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()

	post := func(ruleJSON string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/v1/acl", "application/json", strings.NewReader(ruleJSON))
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

	code, body := post(`{"source_vnet":"10.240.1.0/24","dest_vnet":"10.240.2.0/24","protocol":"tcp","ports":"80,443"}`)
	if code != http.StatusOK {
		t.Fatalf("create status = %d, body = %v", code, body)
	}
	rule := body["rule"].(map[string]any)
	id := int(rule["id"].(float64))
	if id == 0 || rule["source_vnet"] != "10.240.1.0/24" {
		t.Fatalf("created rule = %v", rule)
	}

	code, body = post(`{"source_vnet":"bad","dest_vnet":"10.240.2.0/24","protocol":"tcp"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid create status = %d, body = %v", code, body)
	}

	resp, err := http.Get(srv.URL + "/v1/acl")
	if err != nil {
		t.Fatal(err)
	}
	var list map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if rules, _ := list["rules"].([]any); len(rules) != 1 {
		t.Fatalf("rules = %v", list["rules"])
	}

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/acl/1", nil)
	dresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	dresp.Body.Close()
	if dresp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d", dresp.StatusCode)
	}

	req2, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/acl/1", nil)
	dresp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	dresp2.Body.Close()
	if dresp2.StatusCode != http.StatusNotFound {
		t.Fatalf("double delete status = %d, want 404", dresp2.StatusCode)
	}
}

func TestACLTrustEndpoint(t *testing.T) {
	st := store.NewMem()
	srv := httptest.NewServer(Handler(st, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()

	post := func(body string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/v1/acl/trust", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	// 双向互信：一条请求生成两个方向
	code, body := post(`{"vnet_a":"10.240.1.0/24","vnet_b":"10.240.2.0/24"}`)
	if code != http.StatusOK {
		t.Fatalf("trust status = %d, body = %v", code, body)
	}
	rules, _ := body["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("trust rules = %v", body["rules"])
	}
	r0 := rules[0].(map[string]any)
	r1 := rules[1].(map[string]any)
	if r0["source_vnet"] != "10.240.1.0/24" || r0["dest_vnet"] != "10.240.2.0/24" || r0["protocol"] != "any" {
		t.Fatalf("forward rule = %v", r0)
	}
	if r1["source_vnet"] != "10.240.2.0/24" || r1["dest_vnet"] != "10.240.1.0/24" {
		t.Fatalf("reverse rule = %v", r1)
	}

	// 通配符全网互信（a==b="*"）：单条规则
	code, body = post(`{"vnet_a":"*","vnet_b":"*","protocol":"icmp"}`)
	if code != http.StatusOK {
		t.Fatalf("wildcard trust status = %d", code)
	}
	if rules, _ := body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("wildcard trust rules = %v", body["rules"])
	} else if r := rules[0].(map[string]any); r["source_vnet"] != "*" || r["dest_vnet"] != "*" {
		t.Fatalf("wildcard rule = %v", r)
	}

	// 非法网段 → 400
	if code, _ := post(`{"vnet_a":"bad","vnet_b":"10.240.2.0/24"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid trust status = %d", code)
	}

	// 总计 3 条规则落库
	resp, err := http.Get(srv.URL + "/v1/acl")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if rules, _ := list["rules"].([]any); len(rules) != 3 {
		t.Fatalf("total rules = %v", list["rules"])
	}
}
