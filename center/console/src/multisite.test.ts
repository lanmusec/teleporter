import { describe, expect, it } from 'vitest'
import {
  buildSiteRows,
  defaultAccessGrantOwner,
  filterAccessGrantsBySite,
  prefixMode,
  siteOptions,
  accessGrantAccess,
  accessGrantSiteLabel,
} from './multisite'
import type { OverlayGateway, OverlayAccessGrant } from './types'

function gateway(overrides: Partial<OverlayGateway> & { peer_id: string }): OverlayGateway {
  return { mappings: [], ...overrides }
}

function accessGrant(overrides: Partial<OverlayAccessGrant> & { name: string; real_prefix: string }): OverlayAccessGrant {
  return {
    allowed_user_ids: [1],
    permissions: [{ protocol: 'any', ports: 'any' }],
    enabled: true,
    ...overrides,
  }
}

describe('buildSiteRows', () => {
  it('keeps one row per gateway and normalizes prefix modes', () => {
    const rows = buildSiteRows([
      gateway({
        peer_id: 'peer-a',
        region: 'shanghai',
        mappings: [
          { real_prefix: '192.168.1.0/24', virtual_prefix: '10.241.1.0/24', mode: 'virtual', conflict_group: 'conflict-1' },
          { real_prefix: '10.0.0.0/24', virtual_prefix: '10.241.2.0/24' },
        ],
      }),
      gateway({ peer_id: 'peer-b' }),
    ])
    expect(rows).toHaveLength(2)
    expect(rows[0].mappings.map((entry) => entry.mode)).toEqual(['virtual', 'real'])
    expect(rows[0].modes).toEqual(['virtual', 'real'])
    expect(rows[0].conflictGroups).toEqual(['conflict-1'])
    expect(rows[1].mappings).toEqual([])
    expect(rows[1].modes).toEqual([])
    expect(rows[1].conflictGroups).toEqual([])
  })

  it('deduplicates modes and conflict groups across prefixes', () => {
    const [row] = buildSiteRows([
      gateway({
        peer_id: 'peer-a',
        mappings: [
          { real_prefix: '192.168.1.0/24', virtual_prefix: '10.241.1.0/24', mode: 'virtual', conflict_group: 'conflict-1' },
          { real_prefix: '192.168.2.0/24', virtual_prefix: '10.241.2.0/24', mode: 'virtual', conflict_group: 'conflict-1' },
        ],
      }),
    ])
    expect(row.modes).toEqual(['virtual'])
    expect(row.conflictGroups).toEqual(['conflict-1'])
  })

  it('treats missing modes as real', () => {
    expect(prefixMode({ real_prefix: '10.0.0.0/24', virtual_prefix: '10.241.0.0/24' })).toBe('real')
  })
})

describe('siteOptions', () => {
  it('prefers the center-managed name and falls back to region and peer id', () => {
    const options = siteOptions([
      gateway({ peer_id: 'peer-a', region: 'shanghai', display_name: 'Shanghai office' }),
      gateway({ peer_id: 'peer-b' }),
    ])
    expect(options).toEqual([
      { value: 'peer-a', label: 'Shanghai office' },
      { value: 'peer-b', label: 'peer-b' },
    ])
  })
})

describe('access-grant ownership helpers', () => {
  const sites = [gateway({ peer_id: 'peer-a', region: 'a' }), gateway({ peer_id: 'peer-b' })]
  const accessGrants = [
    accessGrant({
      name: 'a',
      real_prefix: '192.168.1.10/32',
      gateway_peer_id: 'peer-a',
      region: 'a',
    }),
    accessGrant({ name: 'b', real_prefix: '192.168.2.10/32', gateway_peer_id: 'peer-b' }),
    accessGrant({ name: 'legacy', real_prefix: '192.168.3.10/32' }),
  ]

  it('filters access grants by owner and keeps all when unfiltered', () => {
    expect(filterAccessGrantsBySite(accessGrants, 'peer-a').map((entry) => entry.name)).toEqual(['a'])
    expect(filterAccessGrantsBySite(accessGrants, null)).toBe(accessGrants)
    expect(filterAccessGrantsBySite(accessGrants, 'missing')).toEqual([])
  })

  it('preserves an owner and infers only a single site', () => {
    expect(defaultAccessGrantOwner(sites, 'peer-b')).toBe('peer-b')
    expect(defaultAccessGrantOwner(sites)).toBeUndefined()
    expect(defaultAccessGrantOwner([sites[0]])).toBe('peer-a')
    expect(defaultAccessGrantOwner([], 'peer-a')).toBe('peer-a')
  })

  it('labels an access-grant site from name, region and owner without inventing one', () => {
    expect(accessGrantSiteLabel(accessGrants[0])).toBe('a · peer-a')
    expect(
      accessGrantSiteLabel(
        accessGrant({
          name: 'x',
          real_prefix: '10.0.0.1/32',
          gateway_peer_id: 'peer-a',
          gateway_display_name: 'Shanghai office',
          region: 'remote',
        }),
      ),
    ).toBe('Shanghai office')
    expect(accessGrantSiteLabel(accessGrant({ name: 'x', real_prefix: '10.0.0.1/32', region: 'remote' }))).toBe(
      'remote',
    )
    expect(accessGrantSiteLabel(accessGrants[2])).toBe('')
  })
})

describe('accessGrantAccess', () => {
  it('uses the center recommendation for real and virtual access grants', () => {
    expect(
      accessGrantAccess(
        accessGrant({
          name: 'real',
          real_prefix: '192.168.1.10/32',
          virtual_prefix: '10.241.1.10/32',
          recommended_mode: 'real',
          recommended_address: '192.168.1.10',
        }),
      ),
    ).toEqual({ address: '192.168.1.10', mode: 'real', unavailable: false })
    expect(
      accessGrantAccess(
        accessGrant({
          name: 'virtual',
          real_prefix: '192.168.1.10/32',
          virtual_prefix: '10.241.1.10/32',
          recommended_mode: 'virtual',
          recommended_address: '10.241.1.10',
          conflict: true,
        }),
      ),
    ).toEqual({ address: '10.241.1.10', mode: 'virtual', unavailable: false })
  })

  it('falls back to the virtual host when a recommendation is missing', () => {
    expect(
      accessGrantAccess(
        accessGrant({
          name: 'fallback',
          real_prefix: '192.168.1.10/32',
          virtual_prefix: '10.241.1.10/32',
        }),
      ),
    ).toEqual({ address: '10.241.1.10', mode: 'virtual', unavailable: false })
  })

  it('never exposes a stale address for unavailable access grants', () => {
    expect(
      accessGrantAccess(
        accessGrant({
          name: 'orphan',
          real_prefix: '192.168.1.10/32',
          virtual_prefix: '10.241.1.10/32',
          recommended_mode: 'unavailable',
          unavailable_reason: 'owner site is not registered',
        }),
      ),
    ).toEqual({ address: '', mode: 'virtual', unavailable: true })
  })
})
