package httpapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/lanmusec/teleporter/center/internal/store"
)

// networkOverlayView is the read-only virtual-address view for one network.
// VIPs are allocated per client; mappings are allocated per gateway real prefix.
type networkOverlayView struct {
	NetworkUID    uint64               `json:"network_uid"`
	Revision      uint64               `json:"revision"`
	Gateways      []overlayGatewayView `json:"gateways"`
	Clients       []overlayClientView  `json:"clients"`
	OnlineClients int                  `json:"online_clients"`
}

type overlayGatewayView struct {
	PeerID       string               `json:"peer_id"`
	DisplayName  string               `json:"display_name,omitempty"`
	Region       string               `json:"region,omitempty"`
	RelayAddrs   []string             `json:"relay_addrs,omitempty"`
	Capabilities []string             `json:"capabilities,omitempty"`
	ForwardMode  string               `json:"forward_mode,omitempty"`
	Mappings     []overlayMappingView `json:"mappings"`
	LastSeen     string               `json:"last_seen,omitempty"`
}

type overlayMappingView struct {
	RealPrefix    string `json:"real_prefix"`
	VirtualPrefix string `json:"virtual_prefix"`
	Mode          string `json:"mode"`
	ConflictGroup string `json:"conflict_group,omitempty"`
}

type overlayClientView struct {
	DeviceID   uint64 `json:"device_id"`
	UserID     uint64 `json:"user_id,omitempty"`
	Username   string `json:"username,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	PeerID     string `json:"peer_id"`
	VirtualIP  string `json:"virtual_ip"`
	Platform   string `json:"platform,omitempty"`
	AppVersion string `json:"app_version,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
}

type overlaySnapshot struct {
	Revision uint64                `json:"revision"`
	Gateways []overlayGatewayState `json:"gateways"`
	Clients  []overlayClientState  `json:"clients"`
}

type overlayGatewayState struct {
	NetworkUID     uint64            `json:"network_uid"`
	PeerID         string            `json:"peer_id"`
	Region         string            `json:"region,omitempty"`
	RelayAddrs     []string          `json:"relay_addrs,omitempty"`
	Capabilities   []string          `json:"capabilities,omitempty"`
	ForwardMode    string            `json:"forward_mode,omitempty"`
	Prefixes       []overlayPrefix   `json:"prefixes"`
	PrefixModes    map[string]string `json:"prefix_modes,omitempty"`
	ConflictGroups map[string]string `json:"conflict_groups,omitempty"`
	LastSeen       int64             `json:"last_seen_unix,omitempty"`
}

type overlayPrefix struct {
	RealPrefix    string `json:"real_prefix"`
	VirtualPrefix string `json:"virtual_prefix"`
}

type overlayClientState struct {
	DeviceID   uint64   `json:"device_id"`
	PeerID     string   `json:"peer_id"`
	VirtualIP  string   `json:"virtual_ip"`
	Networks   []uint64 `json:"networks"`
	Platform   string   `json:"platform,omitempty"`
	AppVersion string   `json:"app_version,omitempty"`
	LastSeen   int64    `json:"last_seen_unix,omitempty"`
}

func registerNetworkOverlayRoute(mux *http.ServeMux, a *authState, inspector OverlayInspector, log *slog.Logger) {
	// Online clients carry usernames/device names and are visible only to owner/admin; read-only members do not get the snapshot.
	mux.HandleFunc("GET /v1/networks/{network}/overlay", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		if inspector == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error":   "overlay_unavailable",
				"message": "overlay inspector is not configured",
			})
			return
		}
		data, revision, err := inspector.Snapshot()
		if err != nil {
			log.Error("network overlay snapshot", "network", net.ID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			return
		}
		view, err := buildNetworkOverlay(net.UID, revision, data)
		if err != nil {
			log.Error("parse network overlay snapshot", "network", net.ID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			return
		}
		names, nameErr := gatewayDisplayNames(r.Context(), a.store, net.UID)
		if nameErr != nil {
			log.Warn("load gateway display names", "network", net.ID, "err", nameErr)
		} else {
			for i := range view.Gateways {
				view.Gateways[i].DisplayName = names[view.Gateways[i].PeerID]
			}
		}
		enrichClientIdentities(r.Context(), a.store, &view, log)
		writeJSON(w, http.StatusOK, view)
	})
}

// enrichClientIdentities associates device_id in the overlay snapshot with bound
// devices and users. Best-effort: on lookup failure the raw device_id is kept
// and the main address-mapping view is unaffected.
func enrichClientIdentities(ctx context.Context, st store.Store, view *networkOverlayView, log *slog.Logger) {
	if len(view.Clients) == 0 {
		return
	}
	devices, err := st.ListClientDevices(ctx)
	if err != nil {
		log.Warn("load client devices for network overlay", "err", err)
		return
	}
	byID := make(map[uint64]store.ClientDevice, len(devices))
	for _, d := range devices {
		byID[d.ID] = d
	}
	usernames := make(map[uint64]string)
	if users, err := st.ListUsers(ctx); err != nil {
		log.Warn("load users for network overlay", "err", err)
	} else {
		for _, u := range users {
			usernames[u.ID] = u.Username
		}
	}
	for i := range view.Clients {
		d, ok := byID[view.Clients[i].DeviceID]
		if !ok {
			continue
		}
		view.Clients[i].UserID = d.UserID
		view.Clients[i].Username = usernames[d.UserID]
		view.Clients[i].DeviceName = d.Name
	}
}

// buildNetworkOverlay filters the global overlay snapshot down to one network.
// Arrays are always non-nil so the UI can distinguish "empty" from a failed
// response.
func buildNetworkOverlay(networkUID, revision uint64, data []byte) (networkOverlayView, error) {
	var snap overlaySnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return networkOverlayView{}, err
	}
	if revision == 0 {
		revision = snap.Revision
	}
	view := networkOverlayView{
		NetworkUID: networkUID,
		Revision:   revision,
		Gateways:   make([]overlayGatewayView, 0, 1),
		Clients:    make([]overlayClientView, 0),
	}
	for _, gw := range snap.Gateways {
		if gw.NetworkUID != networkUID {
			continue
		}
		mappings := make([]overlayMappingView, 0, len(gw.Prefixes))
		for _, p := range gw.Prefixes {
			mode := gw.PrefixModes[p.RealPrefix]
			if mode == "" {
				mode = "real"
			}
			mappings = append(mappings, overlayMappingView{
				RealPrefix:    p.RealPrefix,
				VirtualPrefix: p.VirtualPrefix,
				Mode:          mode,
				ConflictGroup: gw.ConflictGroups[p.RealPrefix],
			})
		}
		view.Gateways = append(view.Gateways, overlayGatewayView{
			PeerID:       gw.PeerID,
			Region:       gw.Region,
			RelayAddrs:   append([]string(nil), gw.RelayAddrs...),
			Capabilities: append([]string(nil), gw.Capabilities...),
			ForwardMode:  gw.ForwardMode,
			Mappings:     mappings,
			LastSeen:     unixTime(gw.LastSeen),
		})
	}
	for _, client := range snap.Clients {
		if !containsUint64(client.Networks, networkUID) {
			continue
		}
		view.Clients = append(view.Clients, overlayClientView{
			DeviceID:   client.DeviceID,
			PeerID:     client.PeerID,
			VirtualIP:  client.VirtualIP,
			Platform:   client.Platform,
			AppVersion: client.AppVersion,
			LastSeen:   unixTime(client.LastSeen),
		})
	}
	view.OnlineClients = len(view.Clients)
	return view, nil
}

func containsUint64(values []uint64, want uint64) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func unixTime(sec int64) string {
	if sec <= 0 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}
