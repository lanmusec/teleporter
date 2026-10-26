package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lanmusec/teleporter/center/internal/overlayapi"
	"github.com/lanmusec/teleporter/center/internal/store"
)

// nodeView adds the center-managed gateway label to the persisted node row.
type nodeView struct {
	store.Node
	DisplayName string `json:"display_name,omitempty"`
}

func gatewayDisplayNames(ctx context.Context, st store.Store, networkUID uint64) (map[string]string, error) {
	known, err := st.ListKnownPeers(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(known))
	for _, k := range known {
		if k.NetworkUID == networkUID && k.DisplayName != "" {
			names[k.PeerID] = k.DisplayName
		}
	}
	return names, nil
}

// applyGatewayDisplayNames adds the center-managed label to access-grant views.
func applyGatewayDisplayNames(grants []overlayapi.AccessGrantView, names map[string]string) {
	for i := range grants {
		grants[i].GatewayDisplayName = names[grants[i].GatewayPeerID]
	}
}

func registerDisplayNameRoutes(mux *http.ServeMux, a *authState, log *slog.Logger) {
	mux.HandleFunc("PUT /v1/relays/{peer}/name", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireAdmin(w, r); !ok {
			return
		}
		peerID := r.PathValue("peer")
		if peerID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_peer"})
			return
		}
		name, err := decodeDisplayNameBody(w, r)
		if err != nil {
			writeDisplayNameDecodeError(w, err)
			return
		}
		if err := a.store.SetRelayDisplayName(r.Context(), peerID, name); err != nil {
			if errors.Is(err, store.ErrNameConflict) || errors.Is(err, store.ErrNotFound) {
				writeDisplayNameError(w, err)
				return
			}
			storeErr(w, log, "set relay display name", err)
			return
		}
		a.audit(r, "relay.rename", "relay:"+peerID, map[string]any{"display_name": name})
		log.Info("relay display name updated", "user", userOf(r), "peer", peerID, "display_name", name)
		writeJSON(w, http.StatusOK, map[string]any{"peer_id": peerID, "display_name": name})
	})

	mux.HandleFunc("PUT /v1/networks/{network}/gateways/{peer}/name", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		peerID := r.PathValue("peer")
		if peerID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_peer"})
			return
		}
		name, err := decodeDisplayNameBody(w, r)
		if err != nil {
			writeDisplayNameDecodeError(w, err)
			return
		}
		if err := a.store.SetGatewayDisplayName(r.Context(), net.UID, peerID, name); err != nil {
			if errors.Is(err, store.ErrNameConflict) || errors.Is(err, store.ErrNotFound) {
				writeDisplayNameError(w, err)
				return
			}
			storeErr(w, log, "set gateway display name", err)
			return
		}
		a.audit(r, "gateway.rename", "gateway:"+peerID, map[string]any{
			"network": net.ID, "network_uid": net.UID, "display_name": name,
		})
		log.Info("gateway display name updated",
			"user", userOf(r), "network", net.ID, "network_uid", net.UID,
			"peer", peerID, "display_name", name)
		writeJSON(w, http.StatusOK, map[string]any{"peer_id": peerID, "display_name": name})
	})
}
