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

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
