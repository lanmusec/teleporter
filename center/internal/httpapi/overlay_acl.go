package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"

	protocol "github.com/lanmusec/teleporter/proto"
)

type overlayACLRuleRequest struct {
	DeviceIDs  []uint64 `json:"device_ids,omitempty"`
	SrcPrefix  string   `json:"src_prefix,omitempty"`
	DestPrefix string   `json:"dest_prefix"`
	Protocol   string   `json:"protocol,omitempty"`
	Ports      string   `json:"ports,omitempty"`
	Action     string   `json:"action"`
	Enabled    *bool    `json:"enabled,omitempty"`
	Priority   uint32   `json:"priority,omitempty"`
	NotBefore  int64    `json:"not_before,omitempty"`
	NotAfter   int64    `json:"not_after,omitempty"`
}

type overlayACLRuleView struct {
	ID         uint64   `json:"id"`
	DeviceIDs  []uint64 `json:"device_ids,omitempty"`
	SrcPrefix  string   `json:"src_prefix,omitempty"`
	DestPrefix string   `json:"dest_prefix"`
	Protocol   string   `json:"protocol,omitempty"`
	Ports      string   `json:"ports,omitempty"`
	Action     string   `json:"action"`
	Enabled    bool     `json:"enabled"`
	Revision   uint64   `json:"revision,omitempty"`
	Priority   uint32   `json:"priority,omitempty"`
	NotBefore  int64    `json:"not_before,omitempty"`
	NotAfter   int64    `json:"not_after,omitempty"`
}

func overlayACLRuleToView(rule *protocol.OverlayAclRule) overlayACLRuleView {
	return overlayACLRuleView{
		ID:         rule.GetId(),
		DeviceIDs:  append([]uint64(nil), rule.GetDeviceIds()...),
		SrcPrefix:  rule.GetSrcPrefix(),
		DestPrefix: rule.GetDestPrefix(),
		Protocol:   rule.GetProtocol(),
		Ports:      rule.GetPorts(),
		Action:     rule.GetAction(),
		Enabled:    rule.GetEnabled(),
		Revision:   rule.GetRevision(),
		Priority:   rule.GetPriority(),
		NotBefore:  rule.GetNotBefore(),
		NotAfter:   rule.GetNotAfter(),
	}
}

func overlayACLRulesToViews(rules []*protocol.OverlayAclRule) []overlayACLRuleView {
	out := make([]overlayACLRuleView, 0, len(rules))
	for _, rule := range rules {
		out = append(out, overlayACLRuleToView(rule))
	}
	return out
}

// registerOverlayACLRoutes manages administrator overlay ACL rules per network.
// Rules are replaced atomically (PUT); the controller assigns IDs and bumps the
// overlay revision, and the existing snapshot saver persists them.
func registerOverlayACLRoutes(mux *http.ServeMux, a *authState, mgr OverlayACLManager, log *slog.Logger) {
	if mgr == nil {
		return
	}

	mux.HandleFunc("GET /v1/networks/{network}/overlay-acl", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkRead(w, r)
		if !ok {
			return
		}
		rules := mgr.ListNetworkACL(net.UID)
		writeJSON(w, http.StatusOK, map[string]any{
			"rules":    overlayACLRulesToViews(rules),
			"revision": mgr.Revision(),
		})
	})

	mux.HandleFunc("PUT /v1/networks/{network}/overlay-acl", func(w http.ResponseWriter, r *http.Request) {
		net, _, ok := a.requireNetworkWrite(w, r)
		if !ok {
			return
		}
		var req struct {
			Rules []overlayACLRuleRequest `json:"rules"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		rules := make([]*protocol.OverlayAclRule, 0, len(req.Rules))
		for _, item := range req.Rules {
			enabled := true
			if item.Enabled != nil {
				enabled = *item.Enabled
			}
			rules = append(rules, &protocol.OverlayAclRule{
				DeviceIds:  append([]uint64(nil), item.DeviceIDs...),
				SrcPrefix:  item.SrcPrefix,
				DestPrefix: item.DestPrefix,
				Protocol:   item.Protocol,
				Ports:      item.Ports,
				Action:     item.Action,
				Enabled:    enabled,
				Priority:   item.Priority,
				NotBefore:  item.NotBefore,
				NotAfter:   item.NotAfter,
			})
		}
		saved, revision, err := mgr.ReplaceNetworkACL(net.UID, rules)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		a.audit(r, "overlay_acl.put", "network:"+net.ID, map[string]any{
			"network_uid": net.UID,
			"rules":       len(saved),
			"revision":    revision,
		})
		log.Info("overlay ACL saved",
			"user", userOf(r), "network", net.ID, "network_uid", net.UID,
			"rules", len(saved), "revision", revision)
		writeJSON(w, http.StatusOK, map[string]any{
			"rules":    overlayACLRulesToViews(saved),
			"revision": revision,
		})
	})
}
