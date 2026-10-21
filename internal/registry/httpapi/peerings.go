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

	"github.com/lanmusec/teleporter/internal/registry/store"
	"github.com/lanmusec/teleporter/internal/vnet"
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

// peeringTeamView 是 peering 视图中的团队最小摘要（仅 id/name，不含成员）。
type peeringTeamView struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
}

func teamViewOf(t store.Team) peeringTeamView {
	return peeringTeamView{ID: t.ID, Name: t.Name}
}

// peeringView 是网络维度 peering 列表项（peer 为对端网络）。peer 保留以
// 兼容 B1 客户端；peer_network/peer_team 为 T4-B2 显式字段。
type peeringView struct {
	ID          uint64              `json:"id"`
	Peer        peeringNetworkView  `json:"peer"`
	PeerTeam    peeringTeamView     `json:"peer_team"`
	PeerNetwork peeringNetworkView  `json:"peer_network"`
	Status      store.PeeringStatus `json:"status"`
	CreatedAt   time.Time           `json:"created_at"`
	UpdatedAt   time.Time           `json:"updated_at"`
	RequestedBy uint64              `json:"requested_by"`
	ApprovedBy  uint64              `json:"approved_by"`
}

// teamPeeringView 是团队维度 peering 列表项。direction 以当前团队视角：
// internal（同团队）/outgoing（本团队发起）/incoming（对端团队发起，待审批）。
// local_network/peer_network 是当前团队视角的两侧（网络 id 仅在团队内唯一，
// 双方同名 slug 时仍可区分）；network_a/network_b 保留以兼容 B1 客户端。
// 跨团队行的 requested_by/approved_by 置 0，避免跨租户暴露用户 ID。
type teamPeeringView struct {
	ID           uint64              `json:"id"`
	Direction    string              `json:"direction"`
	LocalNetwork peeringNetworkView  `json:"local_network"`
	NetworkA     peeringNetworkView  `json:"network_a"`
	NetworkB     peeringNetworkView  `json:"network_b"`
	PeerTeam     peeringTeamView     `json:"peer_team"`
	PeerNetwork  peeringNetworkView  `json:"peer_network"`
	Status       store.PeeringStatus `json:"status"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
	RequestedBy  uint64              `json:"requested_by"`
	ApprovedBy   uint64              `json:"approved_by"`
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

// peeringDirection 以 teamID 视角推导方向：同团队 internal；本团队网络为
// 发起方 outgoing；否则 incoming。RequestedNetworkUID=0 的存量跨团队行不存在
// （迁移回填），兜底按 outgoing 处理。
func peeringDirection(p store.Peering, teamID uint64, a, b store.Network) string {
	if a.TeamID == b.TeamID {
		return "internal"
	}
	var viewing store.Network
	switch teamID {
	case a.TeamID:
		viewing = a
	case b.TeamID:
		viewing = b
	default:
		return "outgoing"
	}
	if p.RequestedNetworkUID != 0 && viewing.UID == p.RequestedNetworkUID {
		return "outgoing"
	}
	return "incoming"
}

// teamPeerNetwork 返回当前团队视角的对端网络：跨团队取另一侧；同团队取
// 与发起方相对的一侧（默认 network_b）。
func teamPeerNetwork(p store.Peering, teamID uint64, a, b store.Network) store.Network {
	switch {
	case a.TeamID == teamID && b.TeamID != teamID:
		return b
	case b.TeamID == teamID && a.TeamID != teamID:
		return a
	}
	if p.RequestedNetworkUID == a.UID {
		return b
	}
	if p.RequestedNetworkUID == b.UID {
		return a
	}
	return b
}

// networkPeeringView 组装网络维度视图（对端为另一侧网络/团队）。
func networkPeeringView(ctx context.Context, s store.Store, p store.Peering, networkUID uint64) (peeringView, error) {
	local, err := s.GetNetworkByUID(ctx, networkUID)
	if err != nil {
		return peeringView{}, err
	}
	peer, err := s.GetNetworkByUID(ctx, peerNetworkUID(p, networkUID))
	if err != nil {
		return peeringView{}, err
	}
	team, err := s.GetTeam(ctx, peer.TeamID)
	if err != nil {
		return peeringView{}, err
	}
	// 跨团队不暴露对端用户 ID（与团队维度视图一致）。
	reqBy, appBy := p.RequestedBy, p.ApprovedBy
	if local.TeamID != peer.TeamID {
		reqBy, appBy = 0, 0
	}
	return peeringView{
		ID: p.ID, Peer: networkViewOf(peer), PeerTeam: teamViewOf(team),
		PeerNetwork: networkViewOf(peer), Status: p.Status,
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		RequestedBy: reqBy, ApprovedBy: appBy,
	}, nil
}

// teamLocalNetwork 返回当前团队视角的本侧网络：对端网络之外的另一侧。
func teamLocalNetwork(peer, a, b store.Network) store.Network {
	if a.UID != peer.UID {
		return a
	}
	return b
}

// teamPeeringListView 组装团队维度视图（含 direction、local/peer 与对端团队）。
// 跨团队行隐去发起/批准用户 ID（跨租户不可见）。
func teamPeeringListView(ctx context.Context, s store.Store, p store.Peering, teamID uint64,
	na, nb store.Network) (teamPeeringView, error) {
	peerNet := teamPeerNetwork(p, teamID, na, nb)
	localNet := teamLocalNetwork(peerNet, na, nb)
	team, err := s.GetTeam(ctx, peerNet.TeamID)
	if err != nil {
		return teamPeeringView{}, err
	}
	view := teamPeeringView{
		ID: p.ID, Direction: peeringDirection(p, teamID, na, nb),
		LocalNetwork: networkViewOf(localNet),
		NetworkA:     networkViewOf(na), NetworkB: networkViewOf(nb),
		PeerTeam: teamViewOf(team), PeerNetwork: networkViewOf(peerNet),
		Status: p.Status, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
	if na.TeamID == nb.TeamID {
		view.RequestedBy = p.RequestedBy
		view.ApprovedBy = p.ApprovedBy
	}
	return view, nil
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

	// POST /v1/networks/{network}/peerings
	// 同团队（target_team_id 为空或当前团队）：admin+ 发起；跨团队：仅 owner
	// 发起，目标网络按（target_team_id, target_network）解析，缺失一律 404。
	mux.HandleFunc("POST /v1/networks/{network}/peerings", func(w http.ResponseWriter, r *http.Request) {
		si, ok := sessionFrom(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		netw, ok := resolveNetwork(w, r, s)
		if !ok {
			return
		}
		teamID := si.Session.ActiveTeamID
		target := "network:" + netw.ID
		op := "peering.create"
		fail := func(code string, detail map[string]any) {
			if detail == nil {
				detail = map[string]any{}
			}
			detail["network_uid"] = netw.UID
			a.auditPeeringFailure(r, teamID, op, target, code, detail)
		}
		okRate, rerr := a.allowRate(r.Context(),
			fmt.Sprintf("peering-create:user:%d:team:%d", si.User.ID, teamID),
			peeringCreateRateLimit, time.Minute)
		if rerr != nil {
			fail("storage_unavailable", nil)
			a.storageUnavailable(w, rerr)
			return
		}
		if !okRate {
			fail("rate_limited", nil)
			writeRateLimited(w)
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
		targetTeamID := req.TargetTeamID
		if targetTeamID == 0 {
			targetTeamID = teamID
		}
		crossTeam := targetTeamID != teamID
		if crossTeam {
			// 跨团队只允许请求方团队 owner 发起；admin/operator/viewer 一律
			// owner_required（先于目标解析，避免任何团队/网络枚举）。
			op = "peering.request"
			if !roleAtLeast(si.Session.Role, store.RoleOwner) {
				fail("owner_required", map[string]any{"target_team_id": targetTeamID})
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":   "owner_required",
					"message": "跨团队 peering 仅团队 owner 可发起",
				})
				return
			}
		} else if !roleAtLeast(si.Session.Role, store.RoleAdmin) {
			fail("forbidden", nil)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":   "forbidden",
				"message": "当前团队角色无权执行该操作",
			})
			return
		}
		if strings.TrimSpace(req.TargetNetwork) == "" {
			fail("invalid_request", nil)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target_network: required"})
			return
		}
		targetNet, err := lookupNetwork(r.Context(), s, targetTeamID, req.TargetNetwork)
		if errors.Is(err, store.ErrNotFound) {
			// 团队不存在/非成员/网络不存在统一 404，不泄露目标团队存在性。
			fail("not_found", map[string]any{"target_network": req.TargetNetwork, "target_team_id": targetTeamID})
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "message": "target network not found"})
			return
		}
		if err != nil {
			fail("internal", map[string]any{"target_network": req.TargetNetwork, "target_team_id": targetTeamID})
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
			fail(peeringErrorCode(err), map[string]any{"target_network_uid": targetNet.UID, "target_team_id": targetTeamID})
			writePeeringErr(w, log, err)
			return
		}
		targetTeam, err := s.GetTeam(r.Context(), targetNet.TeamID)
		if err != nil {
			storeErr(w, log, "load target team", err)
			return
		}
		detail := map[string]any{
			"peering_id": peer.ID, "status": peer.Status,
			"requester_team_id": teamID,
			"requester_network": netw.ID, "requester_network_uid": netw.UID,
			"target_team_id": targetNet.TeamID,
			"target_network": targetNet.ID, "target_network_uid": targetNet.UID,
		}
		if crossTeam {
			// 发起方与目标团队各记一条（目标团队可见待审批请求）。
			a.audit(r, teamID, "peering.request", fmt.Sprintf("peering:%d", peer.ID), detail)
			a.audit(r, targetNet.TeamID, "peering.request", fmt.Sprintf("peering:%d", peer.ID), detail)
		} else {
			a.audit(r, teamID, "peering.create", fmt.Sprintf("peering:%d", peer.ID), detail)
		}
		log.Info("peering requested", "user", userOf(r), "peering_id", peer.ID,
			"network", netw.ID, "network_uid", netw.UID, "target", targetNet.ID, "target_uid", targetNet.UID,
			"cross_team", crossTeam)
		writeJSON(w, http.StatusOK, map[string]any{"peering": peeringView{
			ID: peer.ID, Peer: networkViewOf(targetNet), PeerTeam: teamViewOf(targetTeam),
			PeerNetwork: networkViewOf(targetNet), Status: peer.Status,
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
			v, err := networkPeeringView(r.Context(), s, p, netw.UID)
			if err != nil {
				storeErr(w, log, "load peer network", err)
				return
			}
			views = append(views, v)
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
			v, err := teamPeeringListView(r.Context(), s, p, team.ID, na, nb)
			if err != nil {
				storeErr(w, log, "load peering peer team", err)
				return
			}
			views = append(views, v)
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
			view, err := teamPeeringListView(r.Context(), s, peer, team.ID, na, nb)
			if err != nil {
				storeErr(w, log, "load peering peer team", err)
				return
			}
			crossTeam := na.TeamID != nb.TeamID
			reqTeamID, targetTeamID := na.TeamID, nb.TeamID
			reqUID := peer.RequestedNetworkUID
			if reqUID == nb.UID {
				reqTeamID, targetTeamID = nb.TeamID, na.TeamID
			}
			detail := map[string]any{
				"peering_id": peer.ID, "status": peer.Status,
				"network_a_uid": peer.NetworkAUID, "network_b_uid": peer.NetworkBUID,
				"requester_team_id": reqTeamID, "target_team_id": targetTeamID,
				"requester_network_uid": reqUID,
			}
			if crossTeam {
				// 审批/拒绝同时通知发起方与目标团队（双方可见状态变化）。
				a.audit(r, reqTeamID, act, fmt.Sprintf("peering:%d", peer.ID), detail)
				a.audit(r, targetTeamID, act, fmt.Sprintf("peering:%d", peer.ID), detail)
			} else {
				a.audit(r, team.ID, act, fmt.Sprintf("peering:%d", peer.ID), detail)
			}
			log.Info("peering decision", "user", userOf(r), "action", act,
				"team_id", team.ID, "peering_id", peer.ID, "status", peer.Status, "cross_team", crossTeam)
			writeJSON(w, http.StatusOK, map[string]any{"peering": view})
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
		peerTeam, err := s.GetTeam(r.Context(), peerNet.TeamID)
		if err != nil {
			storeErr(w, log, "load peer team", err)
			return
		}
		crossTeam := peerNet.TeamID != netw.TeamID
		reqTeamID, targetTeamID := netw.TeamID, peerNet.TeamID
		if peer.RequestedNetworkUID == peerNet.UID {
			reqTeamID, targetTeamID = peerNet.TeamID, netw.TeamID
		}
		detail := map[string]any{
			"peering_id": peer.ID, "status": peer.Status,
			"network": netw.ID, "network_uid": netw.UID,
			"peer_network": peerNet.ID, "peer_network_uid": peerNet.UID,
			"requester_team_id": reqTeamID, "target_team_id": targetTeamID,
			"requester_network_uid": peer.RequestedNetworkUID,
		}
		if crossTeam {
			// 任一侧 owner 可撤销；双方团队均记录。
			a.audit(r, reqTeamID, "peering.revoke", fmt.Sprintf("peering:%d", peer.ID), detail)
			a.audit(r, targetTeamID, "peering.revoke", fmt.Sprintf("peering:%d", peer.ID), detail)
		} else {
			a.audit(r, si.Session.ActiveTeamID, "peering.revoke", fmt.Sprintf("peering:%d", peer.ID), detail)
		}
		log.Info("peering revoked", "user", userOf(r), "peering_id", peer.ID,
			"network", netw.ID, "network_uid", netw.UID, "peer", peerNet.ID, "peer_uid", peerNet.UID,
			"cross_team", crossTeam)
		writeJSON(w, http.StatusOK, map[string]any{"peering": peeringView{
			ID: peer.ID, Peer: networkViewOf(peerNet), PeerTeam: teamViewOf(peerTeam),
			PeerNetwork: networkViewOf(peerNet), Status: peer.Status,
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
