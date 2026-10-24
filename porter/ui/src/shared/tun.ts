export type TrafficMode = 'proxy' | 'tun'

export type TunPhase =
  | 'unsupported'
  | 'disabled'
  | 'pending'
  | 'installing'
  | 'applying'
  | 'active'
  | 'restoring'
  | 'suspended'
  | 'conflict'
  | 'error'

export type TunReason =
  | 'engineOffline'
  | 'egressEmpty'
  | 'socksUnavailable'
  | 'helperNotInstalled'
  | 'helperUnavailable'
  | 'permissionDenied'
  | 'protocolMismatch'
  | 'routeConflict'
  | 'dnsConflict'
  | 'poolConflict'
  | 'localSubnetOverlap'
  | 'networkChanged'
  | 'udpUnsupported'
  | 'ipv6Unsupported'

export interface TunWarning {
  code: string
  detail?: string
}

export interface TunState {
  desired: boolean
  phase: TunPhase
  reason?: TunReason
  message?: string
  helperVersion?: string
  interfaceName?: string
  socksAddr?: string
  egressCidrs?: string[]
  fakeIpCidr?: string
  dnsAddr?: string
  conflicts?: string[]
  warnings?: TunWarning[]
}

export interface TrafficModeState {
  mode: TrafficMode
  switching: boolean
  message?: string
}

export const DEFAULT_TUN_STATE: TunState = {
  desired: false,
  phase: 'disabled',
}

export const DEFAULT_TRAFFIC_MODE_STATE: TrafficModeState = {
  mode: 'proxy',
  switching: false,
}

export const MAX_TUN_DNS_SUFFIXES = 32
export const TUN_FIXED = {
  fakeIpCidr: '198.18.0.0/16',
  tunAddress: '198.18.0.1/16',
  dnsAddr: '198.18.0.2:53',
  mtu: 1280,
} as const

export function normalizeTrafficMode(value: unknown): TrafficMode {
  return value === 'tun' ? 'tun' : 'proxy'
}

export interface TunEgressSource {
  peer_id?: string
  egress_cidrs?: string[]
}

export interface TunEgressCollection {
  cidrs: string[]
  warnings: TunWarning[]
}

interface IPv4Prefix {
  base: number
  bits: number
}

const MAX_EGRESS_CIDRS = 1024
const FAKE_POOL_BASE = ipv4ToInt(198, 18, 0, 0)
const FAKE_POOL_END = FAKE_POOL_BASE + 0xffff

function ipv4ToInt(a: number, b: number, c: number, d: number): number {
  return (a * 0x1000000 + b * 0x10000 + c * 0x100 + d) >>> 0
}

function parseIPv4(raw: string): number | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || (part.length > 1 && part.startsWith('0'))) return null
    const value = Number(part)
    if (value > 255) return null
    octets.push(value)
  }
  return ipv4ToInt(octets[0], octets[1], octets[2], octets[3])
}

function formatIPv4(value: number): string {
  return [
    Math.floor(value / 0x1000000) % 256,
    Math.floor(value / 0x10000) % 256,
    Math.floor(value / 0x100) % 256,
    value % 256,
  ].join('.')
}

function maskFor(bits: number): number {
  if (bits <= 0) return 0
  if (bits >= 32) return 0xffffffff
  return (0xffffffff << (32 - bits)) >>> 0
}

function parseIPv4Prefix(raw: string): IPv4Prefix | null {
  const [host, bitsText, extra] = raw.trim().split('/')
  if (extra !== undefined || bitsText === undefined) return null
  const addr = parseIPv4(host)
  if (addr === null) return null
  if (!/^\d{1,2}$/.test(bitsText)) return null
  const bits = Number(bitsText)
  if (bits < 8 || bits > 32) return null
  const base = (addr & maskFor(bits)) >>> 0
  if (bits === 0) return null
  // Reject the same address ranges the net-helper rejects.
  const first = Math.floor(base / 0x1000000)
  if (first === 0 || first === 127 || (first >= 224 && first <= 239)) return null
  if (first === 169 && Math.floor(base / 0x10000) % 256 === 254) return null
  if (base === 0xffffffff) return null
  if (base <= FAKE_POOL_END && base + 2 ** (32 - bits) - 1 >= FAKE_POOL_BASE) return null
  return { base, bits }
}

function prefixString(prefix: IPv4Prefix): string {
  return `${formatIPv4(prefix.base)}/${prefix.bits}`
}

/** Removes duplicate and contained prefixes, then merges adjacent siblings. */
function mergeIPv4Prefixes(prefixes: IPv4Prefix[]): IPv4Prefix[] {
  const unique = new Map<string, IPv4Prefix>()
  for (const prefix of prefixes) unique.set(prefixString(prefix), prefix)
  let list = [...unique.values()].sort((a, b) => a.base - b.base || a.bits - b.bits)
  const contained: IPv4Prefix[] = []
  for (const prefix of list) {
    if (contained.some((parent) => (prefix.base & maskFor(parent.bits)) >>> 0 === parent.base)) continue
    contained.push(prefix)
  }
  list = contained
  for (let bits = 32; bits > 8; bits--) {
    let merged = true
    while (merged) {
      merged = false
      const siblings = new Map<number, IPv4Prefix>()
      for (const prefix of list) {
        if (prefix.bits === bits) siblings.set(prefix.base, prefix)
      }
      const size = 2 ** (32 - bits)
      for (const prefix of siblings.values()) {
        if (prefix.base % (size * 2) !== 0) continue
        const sibling = siblings.get(prefix.base + size)
        if (!sibling) continue
        list = list.filter(
          (item) =>
            !(
              item.bits === bits &&
              (item.base === prefix.base || item.base === sibling.base)
            ),
        )
        list.push({ base: prefix.base, bits: bits - 1 })
        list.sort((a, b) => a.base - b.base || a.bits - b.bits)
        merged = true
        break
      }
    }
  }
  return list
}

/**
 * Collects gateway egress CIDRs for TUN capture. Invalid, too-wide, and
 * fake-IP-overlapping advertisements are skipped with a warning instead of
 * failing the whole apply.
 */
export function collectEgressCidrs(gateways: TunEgressSource[] | undefined): TunEgressCollection {
  const warnings: TunWarning[] = []
  const parsed: IPv4Prefix[] = []
  const seen = new Set<string>()
  for (const gateway of gateways ?? []) {
    for (const raw of gateway.egress_cidrs ?? []) {
      if (typeof raw !== 'string') continue
      const prefix = parseIPv4Prefix(raw)
      if (!prefix) {
        warnings.push({
          code: 'egressSkipped',
          detail: `${gateway.peer_id ? `${gateway.peer_id}: ` : ''}${raw}`,
        })
        continue
      }
      const key = prefixString(prefix)
      if (seen.has(key)) continue
      seen.add(key)
      parsed.push(prefix)
    }
  }
  const merged = mergeIPv4Prefixes(parsed)
  if (merged.length > MAX_EGRESS_CIDRS) {
    warnings.push({ code: 'egressLimit', detail: String(MAX_EGRESS_CIDRS) })
    return { cidrs: [], warnings }
  }
  return { cidrs: merged.map(prefixString), warnings }
}

/** Whether an IPv4 address belongs to the fixed fake-IP range. */
export function isFakeIpAddress(address: string): boolean {
  const value = parseIPv4(address)
  return value !== null && value >= FAKE_POOL_BASE && value <= FAKE_POOL_END
}

/**
 * Normalizes user-entered internal suffixes to lowercase labels without a
 * leading dot. Invalid entries are dropped rather than persisted.
 */
export function normalizeTunDnsSuffixes(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of value) {
    if (typeof item !== 'string') continue
    const suffix = item.trim().toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '')
    if (!suffix || suffix.length > 253) continue
    const labels = suffix.split('.')
    if (labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) continue
    if (seen.has(suffix)) continue
    seen.add(suffix)
    out.push(suffix)
    if (out.length >= MAX_TUN_DNS_SUFFIXES) break
  }
  return out
}
