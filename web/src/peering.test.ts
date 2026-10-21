import { describe, expect, it } from 'vitest'
import { ApiError } from './api'
import { peeringErrorMessage, peeringStatusColor, peeringStatusLabel } from './peering'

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
})
