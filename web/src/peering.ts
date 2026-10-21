import { ApiError } from './api'
import type {
  PeeringDirection,
  PeeringNetworkRef,
  PeeringStatus,
  TeamPeering,
} from './types'

// T4-B1/B2：placement / peering 稳定 API 错误码的统一提示。
const PEERING_ERROR_TEXT: Record<string, string> = {
  vnet_placement_required: '当前网络未设置虚拟段放置（legacy），不能互联；请先为空的网络设置虚拟段',
  vnet_conflict: '虚拟段与现有网络重叠，请换一个空闲段',
  peering_exists: '互联请求已存在（待批准或已生效）',
  peering_not_pending: '该互联请求已处理，请刷新列表',
  cross_team_peering_not_enabled: '跨团队互联未启用，请联系平台管理员',
  network_not_empty: '仅无节点/路由/enroll token 的空网络可设置虚拟段放置',
  vnet_placement_too_small: '虚拟段过小，无法容纳网关真实网段；请改用更大的放置块',
  invalid_target: '目标网络不合法（不能是自身）',
  target_network_not_found: '目标网络不存在或不属于当前团队',
  invalid_vnet_placement: '虚拟段 CIDR 不合法（须为规范 IPv4 网段且落在地址空间内）',
  not_found: '网络、团队或互联记录不存在（可能已被删除），请刷新后重试',
  owner_required: '跨团队互联仅主管理员（owner）可发起，且仅目标团队主管理员可批准',
  forbidden: '当前角色无权执行该操作',
}

export function peeringErrorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    const code = (err.code || '').trim().toLowerCase().replace(/\s+/g, '_')
    const mapped = PEERING_ERROR_TEXT[code]
    if (mapped) return mapped
  }
  return (err as Error)?.message || '操作失败'
}

const STATUS_LABEL: Record<PeeringStatus, string> = {
  pending: '待批准',
  active: '已生效',
  rejected: '已拒绝',
  revoked: '已撤销',
}

const STATUS_COLOR: Record<PeeringStatus, string> = {
  pending: 'gold',
  active: 'green',
  rejected: 'red',
  revoked: 'default',
}

export function peeringStatusLabel(status: PeeringStatus): string {
  return STATUS_LABEL[status] ?? status
}

export function peeringStatusColor(status: PeeringStatus): string {
  return STATUS_COLOR[status] ?? 'default'
}

const DIRECTION_LABEL: Record<PeeringDirection, string> = {
  incoming: '收到',
  outgoing: '发出',
  internal: '团队内',
}

const DIRECTION_COLOR: Record<PeeringDirection, string> = {
  incoming: 'gold',
  outgoing: 'blue',
  internal: 'default',
}

export function peeringDirectionLabel(direction: PeeringDirection): string {
  return DIRECTION_LABEL[direction] ?? direction
}

export function peeringDirectionColor(direction: PeeringDirection): string {
  return DIRECTION_COLOR[direction] ?? 'default'
}

// 网络 id（slug）仅在团队内唯一：跨团队双方可能同名，不能用 id 判断
// network_a/network_b 中哪一侧是对端。完整比较 name/placement 以区分。
function sameNetworkRef(a: PeeringNetworkRef, b: PeeringNetworkRef): boolean {
  return (
    a.id === b.id &&
    (a.name ?? '') === (b.name ?? '') &&
    (a.vnet_placement ?? '') === (b.vnet_placement ?? '')
  )
}

// 当前团队一侧的网络：优先使用 T4-B2 的 local_network（双方同名 slug 时
// 仍可靠）；旧后端/旧行回退 network_a/network_b 推断。
export function teamLocalNetwork(p: TeamPeering): PeeringNetworkRef {
  if (p.local_network) return p.local_network
  const peer = p.peer_network
  if (peer) {
    const aIsPeer = sameNetworkRef(p.network_a, peer)
    const bIsPeer = sameNetworkRef(p.network_b, peer)
    if (aIsPeer && !bIsPeer) return p.network_b
    if (!aIsPeer && bIsPeer) return p.network_a
  }
  return p.network_a
}

// 当前团队视角的对端网络：优先 peer_network；旧行缺省时取本侧之外的另一侧。
export function teamPeerNetwork(p: TeamPeering): PeeringNetworkRef {
  if (p.peer_network) return p.peer_network
  return sameNetworkRef(teamLocalNetwork(p), p.network_a) ? p.network_b : p.network_a
}
