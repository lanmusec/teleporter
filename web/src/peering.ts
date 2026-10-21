import { ApiError } from './api'
import type { PeeringStatus } from './types'

// T4-B1：placement / peering 稳定 API 错误码的统一提示。
const PEERING_ERROR_TEXT: Record<string, string> = {
  vnet_placement_required: '当前网络未设置虚拟段放置（legacy），不能互联；请先为空的网络设置虚拟段',
  vnet_conflict: '虚拟段与现有网络重叠，请换一个空闲段',
  peering_exists: '互联请求已存在（待批准或已生效）',
  peering_not_pending: '该互联请求已处理，请刷新列表',
  cross_team_peering_not_enabled: '跨团队互联尚未启用（仅支持同团队网络）',
  network_not_empty: '仅无节点/路由/enroll token 的空网络可设置虚拟段放置',
  vnet_placement_too_small: '虚拟段过小，无法容纳网关真实网段；请改用更大的放置块',
  invalid_target: '目标网络不合法（不能是自身）',
  target_network_not_found: '目标网络不存在或不属于当前团队',
  invalid_vnet_placement: '虚拟段 CIDR 不合法（须为规范 IPv4 网段且落在地址空间内）',
  not_found: '网络或互联记录不存在（可能已被删除），请刷新后重试',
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
