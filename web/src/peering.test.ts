import { describe, expect, it } from 'vitest'
import { ApiError } from './api'
import {
  peeringDirectionColor,
  peeringDirectionLabel,
  peeringErrorMessage,
  peeringStatusColor,
  peeringStatusLabel,
  teamLocalNetwork,
  teamPeerNetwork,
} from './peering'
import type { PeeringNetworkRef, TeamPeering } from './types'

const ref = (id: string, name: string, vnet_placement: string): PeeringNetworkRef => ({
  id,
  name,
  vnet_placement,
})

function teamPeering(over: Partial<TeamPeering>): TeamPeering {
  return {
    id: 1,
    direction: 'internal',
    network_a: ref('a', 'A', '10.240.0.0/20'),
    network_b: ref('b', 'B', '10.240.16.0/20'),
    status: 'pending',
    created_at: '',
    updated_at: '',
    requested_by: 0,
    approved_by: 0,
    ...over,
  }
}

describe('peering helpers', () => {
  it('maps stable placement/peering error codes', () => {
    expect(peeringErrorMessage(new ApiError(400, 'raw', 'vnet_placement_required'))).toContain('不能互联')
    expect(peeringErrorMessage(new ApiError(409, 'raw', 'peering_exists'))).toContain('已存在')
    expect(peeringErrorMessage(new ApiError(409, 'raw', 'network_not_empty'))).toContain('空网络')
    expect(peeringErrorMessage(new ApiError(400, 'raw', 'cross_team_peering_not_enabled'))).toContain(
      '跨团队',
    )
    expect(peeringErrorMessage(new ApiError(404, 'raw', 'not_found'))).toContain('刷新')
    expect(peeringErrorMessage(new ApiError(400, 'raw', 'invalid_vnet_placement'))).toContain('CIDR')
    expect(peeringErrorMessage(new ApiError(403, 'raw', 'owner_required'))).toContain('owner')
    expect(peeringErrorMessage(new ApiError(409, 'raw', 'peering_not_pending'))).toContain('已处理')
    expect(peeringErrorMessage(new ApiError(409, 'raw', 'vnet_conflict'))).toContain('重叠')
  })

  it('falls back to backend message for unknown codes', () => {
    expect(peeringErrorMessage(new ApiError(500, '后端繁忙', 'internal'))).toBe('后端繁忙')
    expect(peeringErrorMessage(new Error('boom'))).toBe('boom')
  })

  it('labels and colors every status', () => {
    expect(peeringStatusLabel('pending')).toBe('待批准')
    expect(peeringStatusLabel('active')).toBe('已生效')
    expect(peeringStatusColor('active')).toBe('green')
    expect(peeringStatusColor('revoked')).toBe('default')
  })

  it('labels and colors every direction', () => {
    expect(peeringDirectionLabel('incoming')).toBe('收到')
    expect(peeringDirectionLabel('outgoing')).toBe('发出')
    expect(peeringDirectionLabel('internal')).toBe('团队内')
    expect(peeringDirectionColor('incoming')).toBe('gold')
    expect(peeringDirectionColor('outgoing')).toBe('blue')
    expect(peeringDirectionColor('internal')).toBe('default')
  })

  it('uses local_network/peer_network when both teams use the same slug', () => {
    const a = ref('default', 'A default', '10.240.0.0/20')
    const b = ref('default', 'B default', '10.240.32.0/20')

    // 团队 B 视角（incoming）：本侧为 B，对端为 A，两者 slug 均为 default。
    const incoming = teamPeering({
      direction: 'incoming',
      network_a: a,
      network_b: b,
      local_network: b,
      peer_network: a,
      peer_team: { id: 1, name: 'Team A' },
    })
    expect(teamLocalNetwork(incoming)).toEqual(b)
    expect(teamPeerNetwork(incoming)).toEqual(a)

    // 团队 A 视角（outgoing）：本侧为 A，对端为 B。
    const outgoing = teamPeering({
      direction: 'outgoing',
      network_a: a,
      network_b: b,
      local_network: a,
      peer_network: b,
      peer_team: { id: 2, name: 'Team B' },
    })
    expect(teamLocalNetwork(outgoing)).toEqual(a)
    expect(teamPeerNetwork(outgoing)).toEqual(b)
  })

  it('falls back to network_a/network_b for old rows without explicit fields', () => {
    const a = ref('default', 'A default', '10.240.0.0/20')
    const b = ref('default', 'B default', '10.240.32.0/20')

    // 旧行双方同名 slug：用 name/placement 完整比较排除对端一侧。
    const oldCross = teamPeering({ network_a: a, network_b: b, peer_network: a })
    expect(teamLocalNetwork(oldCross)).toEqual(b)
    expect(teamPeerNetwork(oldCross)).toEqual(a)

    // 同团队旧行：id 在团队内唯一，可直接排除对端。
    const x = ref('x', 'X', '10.240.48.0/20')
    const y = ref('y', 'Y', '10.240.64.0/20')
    const oldInternal = teamPeering({ network_a: x, network_b: y, peer_network: y })
    expect(teamLocalNetwork(oldInternal)).toEqual(x)
    expect(teamPeerNetwork(oldInternal)).toEqual(y)

    // 极旧行连 peer_network 都缺省：默认本侧为 network_a，对端为 network_b。
    const ancient = teamPeering({ network_a: x, network_b: y })
    expect(teamLocalNetwork(ancient)).toEqual(x)
    expect(teamPeerNetwork(ancient)).toEqual(y)

    // 仅缺 peer_network 时，用 local_network 取另一侧作为对端。
    const localOnly = teamPeering({ network_a: a, network_b: b, local_network: b })
    expect(teamLocalNetwork(localOnly)).toEqual(b)
    expect(teamPeerNetwork(localOnly)).toEqual(a)
  })
})
