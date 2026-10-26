import { describe, expect, it } from 'vitest'
import {
  buildSiteRows,
  defaultTargetOwner,
  filterTargetsBySite,
  prefixMode,
  siteOptions,
  targetAccess,
  targetSiteLabel,
} from './multisite'
import type { OverlayGateway, OverlayTarget } from './types'

function gateway(overrides: Partial<OverlayGateway> & { peer_id: string }): OverlayGateway {
  return { mappings: [], ...overrides }
}

function target(overrides: Partial<OverlayTarget> & { name: string; real_prefix: string }): OverlayTarget {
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
  it('labels sites with region and a shortened peer id', () => {
    const options = siteOptions([
      gateway({ peer_id: 'peer-a', region: 'shanghai' }),
      gateway({ peer_id: 'peer-b' }),
    ])
    expect(options).toEqual([
      { value: 'peer-a', label: 'shanghai · peer-a' },
      { value: 'peer-b', label: 'peer-b' },
    ])
  })
})

describe('target ownership helpers', () => {
  const sites = [gateway({ peer_id: 'peer-a', region: 'a' }), gateway({ peer_id: 'peer-b' })]
  const targets = [
    target({
      name: 'a',
      real_prefix: '192.168.1.10/32',
      gateway_peer_id: 'peer-a',
      region: 'a',
    }),
    target({ name: 'b', real_prefix: '192.168.2.10/32', gateway_peer_id: 'peer-b' }),
    target({ name: 'legacy', real_prefix: '192.168.3.10/32' }),
  ]

  it('filters targets by owner and keeps all when unfiltered', () => {
    expect(filterTargetsBySite(targets, 'peer-a').map((entry) => entry.name)).toEqual(['a'])
    expect(filterTargetsBySite(targets, null)).toBe(targets)
    expect(filterTargetsBySite(targets, 'missing')).toEqual([])
  })

  it('preserves an owner and infers only a single site', () => {
    expect(defaultTargetOwner(sites, 'peer-b')).toBe('peer-b')
    expect(defaultTargetOwner(sites)).toBeUndefined()
    expect(defaultTargetOwner([sites[0]])).toBe('peer-a')
    expect(defaultTargetOwner([], 'peer-a')).toBe('peer-a')
  })

  it('labels a target site from region and owner without inventing one', () => {
    expect(targetSiteLabel(targets[0])).toBe('a · peer-a')
    expect(targetSiteLabel(target({ name: 'x', real_prefix: '10.0.0.1/32', region: 'remote' }))).toBe(
      'remote',
    )
    expect(targetSiteLabel(targets[2])).toBe('')
  })
})

describe('targetAccess', () => {
  it('uses the center recommendation for real and virtual targets', () => {
    expect(
      targetAccess(
        target({
          name: 'real',
          real_prefix: '192.168.1.10/32',
          virtual_prefix: '10.241.1.10/32',
          recommended_mode: 'real',
          recommended_address: '192.168.1.10',
        }),
      ),
    ).toEqual({ address: '192.168.1.10', mode: 'real', unavailable: false })
    expect(
      targetAccess(
        target({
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
      targetAccess(
        target({
          name: 'fallback',
          real_prefix: '192.168.1.10/32',
          virtual_prefix: '10.241.1.10/32',
        }),
      ),
    ).toEqual({ address: '10.241.1.10', mode: 'virtual', unavailable: false })
  })

  it('never exposes a stale address for unavailable targets', () => {
    expect(
      targetAccess(
        target({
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
