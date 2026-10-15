package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"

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

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
