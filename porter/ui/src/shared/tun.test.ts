import { describe, expect, it } from 'vitest'
import {
  collectEgressCidrs,
  isFakeIpAddress,
  MAX_TUN_DNS_SUFFIXES,
  normalizeTrafficMode,
  normalizeTunDnsSuffixes,
} from './tun'

describe('normalizeTrafficMode', () => {
  it('only accepts tun and otherwise falls back to proxy', () => {
    expect(normalizeTrafficMode('tun')).toBe('tun')
    expect(normalizeTrafficMode('proxy')).toBe('proxy')
    expect(normalizeTrafficMode('TUN')).toBe('proxy')
    expect(normalizeTrafficMode(undefined)).toBe('proxy')
    expect(normalizeTrafficMode(1)).toBe('proxy')
  })
})

describe('normalizeTunDnsSuffixes', () => {
  it('lowercases, strips dots, and deduplicates suffixes', () => {
    expect(normalizeTunDnsSuffixes(['.Corp.LAN.', 'corp.lan', ' branch.lan ', ''])).toEqual([
      'corp.lan',
      'branch.lan',
    ])
  })

  it('drops invalid entries and non-strings', () => {
    expect(
      normalizeTunDnsSuffixes(['*.corp', 'corp..lan', 'under_score', 'ok.lan', null, 42]),
    ).toEqual(['ok.lan'])
  })

  it('caps the list length', () => {
    const input = Array.from({ length: MAX_TUN_DNS_SUFFIXES + 5 }, (_, i) => `s${i}.lan`)
    expect(normalizeTunDnsSuffixes(input)).toHaveLength(MAX_TUN_DNS_SUFFIXES)
  })

  it('returns an empty list for non-array values', () => {
    expect(normalizeTunDnsSuffixes('corp.lan')).toEqual([])
    expect(normalizeTunDnsSuffixes(undefined)).toEqual([])
  })
})

describe('collectEgressCidrs', () => {
  it('merges duplicates, contained prefixes, and adjacent siblings', () => {
    const result = collectEgressCidrs([
      {
        peer_id: 'peer-a',
        egress_cidrs: ['10.10.1.0/24', '10.10.0.0/24', '10.10.0.0/25', '10.10.0.7/24'],
      },
      { peer_id: 'peer-b', egress_cidrs: ['192.168.50.0/24'] },
    ])
    expect(result.cidrs).toEqual(['10.10.0.0/23', '192.168.50.0/24'])
    expect(result.warnings).toEqual([])
  })

  it('skips invalid, default, loopback, multicast, link-local, and fake-IP-overlapping prefixes', () => {
    const result = collectEgressCidrs([
      {
        peer_id: 'peer-a',
        egress_cidrs: [
          '0.0.0.0/0',
          '0.0.0.0/8',
          '127.0.0.0/8',
          '224.0.0.0/4',
          '169.254.0.0/16',
          '198.18.0.0/16',
          '198.0.0.0/8',
          '2001:db8::/32',
          '10.0.0.0/33',
          ' 10.10.0.0/24 ',
        ],
      },
    ])
    expect(result.cidrs).toEqual(['10.10.0.0/24'])
    expect(result.warnings).toHaveLength(9)
    expect(result.warnings[0]).toEqual({
      code: 'egressSkipped',
      detail: 'peer-a: 0.0.0.0/0',
    })
  })

  it('fails closed when the merged list exceeds the helper limit', () => {
    const cidrs = Array.from({ length: 1025 }, (_, i) => `11.0.${Math.floor((i * 2) / 256)}.${(i * 2) % 256}/32`)
    const result = collectEgressCidrs([{ egress_cidrs: cidrs }])
    expect(result.cidrs).toEqual([])
    expect(result.warnings).toEqual([{ code: 'egressLimit', detail: '1024' }])
  })

  it('tolerates missing gateway data', () => {
    expect(collectEgressCidrs(undefined)).toEqual({ cidrs: [], warnings: [] })
    expect(collectEgressCidrs([{}])).toEqual({ cidrs: [], warnings: [] })
  })
})

describe('isFakeIpAddress', () => {
  it('matches only the fixed fake-IP pool', () => {
    expect(isFakeIpAddress('198.18.0.1')).toBe(true)
    expect(isFakeIpAddress('198.18.255.255')).toBe(true)
    expect(isFakeIpAddress('198.19.0.1')).toBe(false)
    expect(isFakeIpAddress('10.0.0.1')).toBe(false)
    expect(isFakeIpAddress('not-an-ip')).toBe(false)
  })
})
