package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/njarr/overlink/internal/registry/store"
	"github.com/njarr/overlink/internal/vnet"
)

// errPlacementSpaceExhausted 表示 vnet_space 内已无指定掩码的空闲 placement。
var errPlacementSpaceExhausted = errors.New("vnet placement space exhausted")

const (
	// minPlacementPrefix / maxPlacementPrefix 限定空闲块枚举的掩码范围：
	// 过小的 prefix（如 /30）会生成数十万块，须防止只读端点成为 DoS 放大器。
	minPlacementPrefix = 16
	maxPlacementPrefix = 24
	// maxPlacementFreeBlocks 限制单次响应返回的空闲块数量。
	maxPlacementFreeBlocks = 512
	// peeringCreateRateLimit 是每用户/每团队每分钟的 peering 创建尝试上限。
	peeringCreateRateLimit = 10
)

// clampPlacementPrefix 把请求的 prefix 收敛到 [max(spaceMask, 16), 24]。
// vnet_space 本身大于 /24 时无法安全枚举（返回错误，由调用方拒绝）。
func clampPlacementPrefix(spaceMask, prefix int) (int, error) {
	lo := spaceMask
	if lo < minPlacementPrefix {
		lo = minPlacementPrefix
	}
	if lo > maxPlacementPrefix {
		return 0, fmt.Errorf("vnet_space /%d is too small for bounded placement listing", spaceMask)
	}
	if prefix < lo {
		prefix = lo
	}
	if prefix > maxPlacementPrefix {
		prefix = maxPlacementPrefix
	}
	return prefix, nil
}

// validateNetworkPlacement 校验显式 placement：规范 IPv4 CIDR、完整落在
// vnet_space 内、掩码在 [space, /30]；返回规范化 CIDR。
func validateNetworkPlacement(space *vnet.Pool, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	ip, n, err := net.ParseCIDR(raw)
	if err != nil || ip.To4() == nil || n.IP.To4() == nil {
		return "", fmt.Errorf("must be a valid IPv4 CIDR")
	}
	canonical := n.String()
	if canonical != raw {
		return "", fmt.Errorf("must be a canonical network address (got %s, want %s)", raw, canonical)
	}
	spaceMask := vnet.MaskSize(space.CIDR())
	ones, bits := n.Mask.Size()
	if bits != 32 || ones < spaceMask || ones > 30 {
		return "", fmt.Errorf("must be within %s and use a prefix in [/%d, /30]", space.CIDR(), spaceMask)
	}
	if !vnet.Contains(space.CIDR(), n) {
		return "", fmt.Errorf("must be fully inside vnet_space %s", space.CIDR())
	}
	return canonical, nil
}

// suggestNetworkPlacement 从全局已用 placement 计算首个空闲块（prefix）。
func suggestNetworkPlacement(ctx context.Context, s store.Store, space *vnet.Pool, prefix int) (string, error) {
	placements, err := s.ListVnetPlacements(ctx)
	if err != nil {
		return "", err
	}
	used := make([]*net.IPNet, 0, len(placements))
	for _, p := range placements {
		_, n, err := net.ParseCIDR(p.CIDR)
		if err != nil {
			return "", fmt.Errorf("stored placement %q: %w", p.CIDR, err)
		}
		used = append(used, n)
	}
	block := vnet.FindBlock(vnet.Subtract(space.CIDR(), used), prefix)
	if block == nil {
		return "", errPlacementSpaceExhausted
	}
	return block.String(), nil
}

// peeringNetworkView 是 peering 视图中的网络摘要（不含跨团队敏感信息）。
type peeringNetworkView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	VnetPlacement string `json:"vnet_placement,omitempty"`
}

func networkViewOf(n store.Network) peeringNetworkView {
	return peeringNetworkView{ID: n.ID, Name: n.Name, VnetPlacement: n.VnetPlacement}
}

// peeringView 是网络维度 peering 列表项（peer 为对端网络）。
type peeringView struct {
	ID          uint64              `json:"id"`
	Peer        peeringNetworkView  `json:"peer"`
	Status      store.PeeringStatus `json:"status"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
	RequestedBy uint64              `json:"requested_by"`
	ApprovedBy  uint64              `json:"approved_by"`
}

// teamPeeringView 是团队维度 peering 列表项（同团队 B1：两端网络均展示）。
type teamPeeringView struct {
	ID          uint64              `json:"id"`
	NetworkA    peeringNetworkView  `json:"network_a"`
	NetworkB    peeringNetworkView  `json:"network_b"`
	Status      store.PeeringStatus `json:"status"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
	RequestedBy uint64              `json:"requested_by"`
	ApprovedBy  uint64              `json:"approved_by"`
}

func peeringInvolves(p store.Peering, networkUID uint64) bool {
	return p.NetworkAUID == networkUID || p.NetworkBUID == networkUID
}

func peerNetworkUID(p store.Peering, networkUID uint64) uint64 {
	if p.NetworkAUID == networkUID {
		return p.NetworkBUID
	}
	return p.NetworkAUID
}

// registerPeeringRoutes 注册 vnet placement 只读/设置与同团队 peering 端点。
func registerPeeringRoutes(mux *http.ServeMux, a *authState, log *slog.Logger, space *vnet.Pool, placementPrefix int) {
	s := a.store

	// GET /v1/vnet-placements?prefix=20（operator+ 只读）
	mux.HandleFunc("GET /v1/vnet-placements", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleOperator)
		if !ok {
			return
		}
		prefix := placementPrefix
		if raw := r.URL.Query().Get("prefix"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid prefix"})
				return
			}
			prefix = n
		}
		spaceMask := vnet.MaskSize(space.CIDR())
		prefix, err := clampPlacementPrefix(spaceMask, prefix)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		placements, err := s.ListVnetPlacements(r.Context())
		if err != nil {
			storeErr(w, log, "list vnet placements", err)
			return
		}
		used := make([]*net.IPNet, 0, len(placements))
		type usedView struct {
			CIDR        string `json:"cidr"`
			Occupied    bool   `json:"occupied,omitempty"`
			NetworkID   string `json:"network_id,omitempty"`
			NetworkName string `json:"network_name,omitempty"`
		}
		usedViews := make([]usedView, 0, len(placements))
		for _, p := range placements {
			_, n, err := net.ParseCIDR(p.CIDR)
			if err != nil {
				storeErr(w, log, "parse stored placement", err)
				return
			}
			used = append(used, n)
			if p.TeamID == si.Session.ActiveTeamID {
				// 本团队只读视图保留网络标识，便于选择 placement。
				usedViews = append(usedViews, usedView{
					CIDR: p.CIDR, NetworkID: p.NetworkID, NetworkName: p.NetworkName,
				})
				continue
			}
			// 其它团队只暴露已占用地址块，不泄露团队/网络身份。
			usedViews = append(usedViews, usedView{CIDR: p.CIDR, Occupied: true})
		}
		freeBlocks := vnet.FindBlocks(vnet.Subtract(space.CIDR(), used), prefix)
		if len(freeBlocks) > maxPlacementFreeBlocks {
			freeBlocks = freeBlocks[:maxPlacementFreeBlocks]
		}
		free := make([]string, 0, len(freeBlocks))
		for _, b := range freeBlocks {
			free = append(free, b.String())
		}
		suggested := ""
		if len(free) > 0 {
			suggested = free[0]
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"space": space.CIDR().String(), "prefix": prefix,
			"used": usedViews, "free": free, "suggested": suggested,
		})
	})

	// PUT /v1/networks/{network}/vnet-placement（owner/admin；仅空网络）
	mux.HandleFunc("PUT /v1/networks/{network}/vnet-placement", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleAdmin); !ok {
			return
		}
		netw, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		var req struct {
			CIDR string `json:"cidr"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		cidr, err := validateNetworkPlacement(space, req.CIDR)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vnet_placement", "message": err.Error()})
			return
		}
		old := netw.VnetPlacement
		err = s.UpdateNetworkPlacement(r.Context(), netw.UID, cidr)
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "network not found"})
			return
		case errors.Is(err, store.ErrNotEmpty):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "network_not_empty",
				"message": "仅无节点/路由/enroll token 的空网络可设置 placement",
			})
			return
		case errors.Is(err, store.ErrLocked):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "network_locked",
				"message": "网络已开始节点注册，vnet_placement 不可再修改",
			})
			return
		case errors.Is(err, store.ErrExists):
			writeJSON(w, http.StatusConflict, map[string]string{
				"error":   "vnet_conflict",
				"message": fmt.Sprintf("vnet_placement %s 与现有网络重叠", cidr),
			})
			return
		case errors.Is(err, store.ErrInvalidArgument):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vnet_placement"})
			return
		case err != nil:
			storeErr(w, log, "update vnet placement", err)
			return
		}
		saved, err := s.GetNetworkByUID(r.Context(), netw.UID)
		if err != nil {
			storeErr(w, log, "load network after placement", err)
			return
		}
		a.audit(r, activeTeamID(r), "network.vnet_placement", "network:"+saved.ID,
			map[string]any{"network_uid": saved.UID, "from": old, "to": saved.VnetPlacement})
		log.Info("vnet placement updated", "user", userOf(r), "network", saved.ID,
			"network_uid", saved.UID, "from", old, "to", saved.VnetPlacement)
		writeJSON(w, http.StatusOK, map[string]any{"network": saved})
	})

	// POST /v1/networks/{network}/peerings（admin+；同团队、双方 placed）
	mux.HandleFunc("POST /v1/networks/{network}/peerings", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleAdmin)
		if !ok {
			return
		}
		netw, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		teamID := si.Session.ActiveTeamID
		target := "network:" + netw.ID
		fail := func(code string, detail map[string]any) {
			if detail == nil {
				detail = map[string]any{}
			}
			detail["network_uid"] = netw.UID
			a.auditPeeringFailure(r, teamID, "peering.create", target, code, detail)
		}
		if !a.allowRate(fmt.Sprintf("peering-create:user:%d:team:%d", si.User.ID, teamID),
			peeringCreateRateLimit, time.Minute) {
			fail("rate_limited", nil)
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error":   "rate_limited",
				"message": "peering 创建请求过于频繁，请稍后重试",
			})
			return
		}
		var req struct {
			TargetNetwork string `json:"target_network"`
			TargetTeamID  uint64 `json:"target_team_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			fail("invalid_json", nil)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		if req.TargetTeamID != 0 && req.TargetTeamID != teamID {
			fail("cross_team_peering_not_enabled", map[string]any{"target_team_id": req.TargetTeamID})
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "cross_team_peering_not_enabled",
				"message": "跨团队 peering 尚未启用（T4-B2）",
			})
			return
		}
		if strings.TrimSpace(req.TargetNetwork) == "" {
			fail("invalid_request", nil)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_network: required"})
			return
		}
		targetNet, err := lookupNetwork(r.Context(), s, teamID, req.TargetNetwork)
		if errors.Is(err, store.ErrNotFound) {
			fail("not_found", map[string]any{"target_network": req.TargetNetwork})
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "target network not found"})
			return
		}
		if err != nil {
			fail("internal", map[string]any{"target_network": req.TargetNetwork})
			storeErr(w, log, "load target network", err)
			return
		}
		if targetNet.UID == netw.UID {
			fail("invalid_target", nil)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target", "message": "目标网络不能是自身"})
			return
		}
		peer, err := s.CreatePeering(r.Context(), netw.UID, targetNet.UID, si.User.ID)
		if err != nil {
			fail(peeringErrorCode(err), map[string]any{"target_network_uid": targetNet.UID})
			writePeeringErr(w, log, err)
			return
		}
		a.audit(r, teamID, "peering.create", fmt.Sprintf("peering:%d", peer.ID), map[string]any{
			"network": netw.ID, "network_uid": netw.UID,
			"target_network": targetNet.ID, "target_network_uid": targetNet.UID,
			"status": peer.Status,
		})
		log.Info("peering requested", "user", userOf(r), "peering_id", peer.ID,
			"network", netw.ID, "network_uid", netw.UID, "target", targetNet.ID, "target_uid", targetNet.UID)
		writeJSON(w, http.StatusOK, map[string]any{"peering": peeringView{
			ID: peer.ID, Peer: networkViewOf(targetNet), Status: peer.Status,
			CreatedAt: peer.CreatedAt, UpdatedAt: peer.UpdatedAt,
			RequestedBy: peer.RequestedBy, ApprovedBy: peer.ApprovedBy,
		}})
	})

	// GET /v1/networks/{network}/peerings（viewer+）
	mux.HandleFunc("GET /v1/networks/{network}/peerings", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireActiveRole(w, r, store.RoleViewer); !ok {
			return
		}
		netw, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		peerings, err := s.ListPeeringsForNetwork(r.Context(), netw.UID)
		if err != nil {
			writePeeringErr(w, log, err)
			return
		}
		views := make([]peeringView, 0, len(peerings))
		for _, p := range peerings {
			peerNet, err := s.GetNetworkByUID(r.Context(), peerNetworkUID(p, netw.UID))
			if err != nil {
				storeErr(w, log, "load peer network", err)
				return
			}
			views = append(views, peeringView{
				ID: p.ID, Peer: networkViewOf(peerNet), Status: p.Status,
				CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
				RequestedBy: p.RequestedBy, ApprovedBy: p.ApprovedBy,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"peerings": views})
	})

	// GET /v1/teams/{id}/peerings?status=（admin+）
	mux.HandleFunc("GET /v1/teams/{id}/peerings", func(w http.ResponseWriter, r *http.Request) {
		team, _, _, ok := a.teamAccess(w, r, store.RoleAdmin)
		if !ok {
			return
		}
		status := store.PeeringStatus(strings.TrimSpace(r.URL.Query().Get("status")))
		if status != "" && !status.Valid() {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status"})
			return
		}
		peerings, err := s.ListPeeringsForTeam(r.Context(), team.ID, status)
		if err != nil {
			writePeeringErr(w, log, err)
			return
		}
		views := make([]teamPeeringView, 0, len(peerings))
		for _, p := range peerings {
			na, err := s.GetNetworkByUID(r.Context(), p.NetworkAUID)
			if err != nil {
				storeErr(w, log, "load peering network a", err)
				return
			}
			nb, err := s.GetNetworkByUID(r.Context(), p.NetworkBUID)
			if err != nil {
				storeErr(w, log, "load peering network b", err)
				return
			}
			views = append(views, teamPeeringView{
				ID: p.ID, NetworkA: networkViewOf(na), NetworkB: networkViewOf(nb),
				Status: p.Status, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
				RequestedBy: p.RequestedBy, ApprovedBy: p.ApprovedBy,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"peerings": views})
	})

	// POST /v1/teams/{id}/peerings/{pid}/accept|reject（owner）
	handleDecision := func(accept bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			team, _, si, ok := a.teamAccess(w, r, store.RoleOwner)
			if !ok {
				return
			}
			act := "peering.accept"
			if !accept {
				act = "peering.reject"
			}
			pid, err := strconv.ParseUint(r.PathValue("pid"), 10, 64)
			if err != nil || pid == 0 {
				a.auditPeeringFailure(r, team.ID, act, "peering", "invalid_request", nil)
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid peering id"})
				return
			}
			var peer store.Peering
			if accept {
				peer, err = s.AcceptPeering(r.Context(), team.ID, pid, si.User.ID)
			} else {
				peer, err = s.RejectPeering(r.Context(), team.ID, pid)
			}
			if err != nil {
				a.auditPeeringFailure(r, team.ID, act, fmt.Sprintf("peering:%d", pid),
					peeringErrorCode(err), map[string]any{"peering_id": pid})
				writePeeringErr(w, log, err)
				return
			}
			na, err := s.GetNetworkByUID(r.Context(), peer.NetworkAUID)
			if err != nil {
				storeErr(w, log, "load peering network a", err)
				return
			}
			nb, err := s.GetNetworkByUID(r.Context(), peer.NetworkBUID)
			if err != nil {
				storeErr(w, log, "load peering network b", err)
				return
			}
			a.audit(r, team.ID, act, fmt.Sprintf("peering:%d", peer.ID), map[string]any{
				"peering_id": peer.ID, "status": peer.Status,
				"network_a_uid": peer.NetworkAUID, "network_b_uid": peer.NetworkBUID,
			})
			log.Info("peering decision", "user", userOf(r), "action", act,
				"team_id", team.ID, "peering_id", peer.ID, "status", peer.Status)
			writeJSON(w, http.StatusOK, map[string]any{"peering": teamPeeringView{
				ID: peer.ID, NetworkA: networkViewOf(na), NetworkB: networkViewOf(nb),
				Status: peer.Status, CreatedAt: peer.CreatedAt, UpdatedAt: peer.UpdatedAt,
				RequestedBy: peer.RequestedBy, ApprovedBy: peer.ApprovedBy,
			}})
		}
	}
	mux.HandleFunc("POST /v1/teams/{id}/peerings/{pid}/accept", handleDecision(true))
	mux.HandleFunc("POST /v1/teams/{id}/peerings/{pid}/reject", handleDecision(false))

	// DELETE /v1/networks/{network}/peerings/{pid}（owner）→ revoked
	mux.HandleFunc("DELETE /v1/networks/{network}/peerings/{pid}", func(w http.ResponseWriter, r *http.Request) {
		si, ok := requireActiveRole(w, r, store.RoleOwner)
		if !ok {
			return
		}
		netw, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		pid, err := strconv.ParseUint(r.PathValue("pid"), 10, 64)
		if err != nil || pid == 0 {
			a.auditPeeringFailure(r, si.Session.ActiveTeamID, "peering.revoke", "network:"+netw.ID,
				"invalid_request", map[string]any{"network_uid": netw.UID})
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid peering id"})
			return
		}
		existing, err := s.GetPeering(r.Context(), pid)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !peeringInvolves(existing, netw.UID)) {
			a.auditPeeringFailure(r, si.Session.ActiveTeamID, "peering.revoke", "network:"+netw.ID,
				"not_found", map[string]any{"network_uid": netw.UID, "peering_id": pid})
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "peering not found"})
			return
		}
		if err != nil {
			a.auditPeeringFailure(r, si.Session.ActiveTeamID, "peering.revoke", "network:"+netw.ID,
				"internal", map[string]any{"network_uid": netw.UID, "peering_id": pid})
			storeErr(w, log, "load peering", err)
			return
		}
		peer, err := s.RevokePeering(r.Context(), si.Session.ActiveTeamID, pid)
		if err != nil {
			a.auditPeeringFailure(r, si.Session.ActiveTeamID, "peering.revoke", "network:"+netw.ID,
				peeringErrorCode(err), map[string]any{"network_uid": netw.UID, "peering_id": pid})
			writePeeringErr(w, log, err)
			return
		}
		peerNet, err := s.GetNetworkByUID(r.Context(), peerNetworkUID(peer, netw.UID))
		if err != nil {
			storeErr(w, log, "load peer network", err)
			return
		}
		a.audit(r, si.Session.ActiveTeamID, "peering.revoke", fmt.Sprintf("peering:%d", peer.ID), map[string]any{
			"peering_id": peer.ID, "status": peer.Status,
			"network": netw.ID, "network_uid": netw.UID,
			"peer_network": peerNet.ID, "peer_network_uid": peerNet.UID,
		})
		log.Info("peering revoked", "user", userOf(r), "peering_id", peer.ID,
			"network", netw.ID, "network_uid", netw.UID, "peer", peerNet.ID, "peer_uid", peerNet.UID)
		writeJSON(w, http.StatusOK, map[string]any{"peering": peeringView{
			ID: peer.ID, Peer: networkViewOf(peerNet), Status: peer.Status,
			CreatedAt: peer.CreatedAt, UpdatedAt: peer.UpdatedAt,
			RequestedBy: peer.RequestedBy, ApprovedBy: peer.ApprovedBy,
		}})
	})
}

// auditPeeringFailure 记录 peering 操作失败（action = peering.<op>.failure）。
// detail 仅含错误码与资源标识（网络/peering ID），不含任何凭据或载荷。
func (a *authState) auditPeeringFailure(r *http.Request, teamID uint64, action, target, code string, detail map[string]any) {
	d := make(map[string]any, len(detail)+1)
	for k, v := range detail {
		d[k] = v
	}
	d["error"] = code
	a.audit(r, teamID, action+".failure", target, d)
}

// peeringErrorCode 把 store 错误映射为稳定 API/审计错误码（与 writePeeringErr 一致）。
func peeringErrorCode(err error) string {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return "not_found"
	case errors.Is(err, store.ErrPeeringCrossTeam):
		return "cross_team_peering_not_enabled"
	case errors.Is(err, store.ErrPlacementRequired):
		return "vnet_placement_required"
	case errors.Is(err, store.ErrVnetConflict):
		return "vnet_conflict"
	case errors.Is(err, store.ErrPeeringNotPending):
		return "peering_not_pending"
	case errors.Is(err, store.ErrExists):
		return "peering_exists"
	case errors.Is(err, store.ErrLocked):
		return "network_locked"
	case errors.Is(err, store.ErrInvalidArgument):
		return "invalid_request"
	default:
		return "internal"
	}
}

// writePeeringErr 把 store 的 peering 错误映射为稳定 API 错误码。
func writePeeringErr(w http.ResponseWriter, log *slog.Logger, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	case errors.Is(err, store.ErrPeeringCrossTeam):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":   "cross_team_peering_not_enabled",
			"message": "跨团队 peering 尚未启用（T4-B2）",
		})
	case errors.Is(err, store.ErrPlacementRequired):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":   "vnet_placement_required",
			"message": "legacy 网络没有 vnet_placement，不能 peering；请为空的网络设置 placement",
		})
	case errors.Is(err, store.ErrVnetConflict):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":   "vnet_conflict",
			"message": "双方 vnet placement 存在重叠",
		})
	case errors.Is(err, store.ErrPeeringNotPending):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":   "peering_not_pending",
			"message": "peering 不处于 pending 状态",
		})
	case errors.Is(err, store.ErrExists):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":   "peering_exists",
			"message": "peering 已存在（pending 或 active）",
		})
	case errors.Is(err, store.ErrInvalidArgument):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	default:
		storeErr(w, log, "peering operation", err)
	}
}
