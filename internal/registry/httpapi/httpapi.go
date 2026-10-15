package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/njarr/overlink/internal/acl"
	"github.com/njarr/overlink/internal/registry/store"
)

func Handler(s store.Store, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		nodes, err := s.ListNodes(r.Context())
		if err != nil {
			log.Error("http list nodes", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
			return
		}
		if nodes == nil {
			nodes = []store.Node{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
	})

	mux.HandleFunc("GET /v1/routes", func(w http.ResponseWriter, r *http.Request) {
		routes, err := s.Routes(r.Context())
		if err != nil {
			log.Error("http list routes", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
			return
		}
		if routes == nil {
			routes = []store.Route{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
	})

	mux.HandleFunc("GET /v1/acl", func(w http.ResponseWriter, r *http.Request) {
		rules, err := s.ListACL(r.Context())
		if err != nil {
			log.Error("http list acl", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
			return
		}
		if rules == nil {
			rules = []acl.Rule{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
	})

	mux.HandleFunc("POST /v1/acl", func(w http.ResponseWriter, r *http.Request) {
		var rule acl.Rule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if err := rule.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		saved, rev, err := s.PutACL(r.Context(), rule)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
			return
		}
		if err != nil {
			log.Error("http put acl", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
			return
		}
		log.Info("acl rule saved", "id", saved.ID, "source_vnet", saved.SourceVNet, "dest_vnet", saved.DestVNet, "protocol", saved.Protocol, "ports", saved.Ports, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rule": saved, "revision": rev})
	})

	mux.HandleFunc("DELETE /v1/acl/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		rev, err := s.DeleteACL(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
			return
		}
		if err != nil {
			log.Error("http delete acl", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
			return
		}
		log.Info("acl rule deleted", "id", id, "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "revision": rev})
	})

	// 互信便捷入口：一次调用生成两个方向的规则（direction 独立授权仍然成立，
	// 只是免去漏配反向方向的负担）。支持通配符 "*"：{"vnet_a":"*","vnet_b":"*"}
	// 即全网互信（生成单条 "* -> *" 规则）。
	mux.HandleFunc("POST /v1/acl/trust", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			VnetA    string `json:"vnet_a"`
			VnetB    string `json:"vnet_b"`
			Protocol string `json:"protocol"`
			Ports    string `json:"ports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if req.Protocol == "" {
			req.Protocol = "any"
		}
		forward := acl.Rule{SourceVNet: req.VnetA, DestVNet: req.VnetB, Protocol: req.Protocol, Ports: req.Ports}
		if err := forward.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		rules := []acl.Rule{forward}
		if req.VnetA != req.VnetB {
			rules = append(rules, forward.Reversed())
		}
		var saved []acl.Rule
		var rev uint64
		for _, rule := range rules {
			s, r2, err := s.PutACL(r.Context(), rule)
			if err != nil {
				log.Error("http put acl (trust)", "err", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store failure"})
				return
			}
			saved = append(saved, s)
			rev = r2
		}
		log.Info("acl trust saved",
			"vnet_a", req.VnetA, "vnet_b", req.VnetB,
			"protocol", req.Protocol, "ports", req.Ports, "rules", len(saved), "revision", rev)
		writeJSON(w, http.StatusOK, map[string]any{"rules": saved, "revision": rev})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
