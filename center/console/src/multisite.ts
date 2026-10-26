import type { OverlayGateway, OverlayMapping, OverlayTarget } from './types'
import { shortId } from './utils'

export type PrefixMode = 'real' | 'virtual'

export interface SiteMapping {
  mapping: OverlayMapping
  mode: PrefixMode
}

export interface SiteRow {
  gateway: OverlayGateway
  mappings: SiteMapping[]
  // Distinct modes in registration order; zero mappings is an empty list.
  modes: PrefixMode[]
  conflictGroups: string[]
}

export interface SiteOption {
  value: string
  label: string
}

export interface TargetAccess {
  address: string
  mode: PrefixMode
  unavailable: boolean
}

export function prefixMode(mapping: OverlayMapping): PrefixMode {
  return mapping.mode === 'virtual' ? 'virtual' : 'real'
}

// buildSiteRows keeps one row per gateway/site and preserves real-prefix order.
// A site with no mapping still gets a row so an empty registration is visible.
export function buildSiteRows(gateways: OverlayGateway[]): SiteRow[] {
  return gateways.map((gateway) => {
    const mappings = (gateway.mappings ?? []).map((mapping) => ({
      mapping,
      mode: prefixMode(mapping),
    }))
    const modes: PrefixMode[] = []
    const conflictGroups: string[] = []
    for (const entry of mappings) {
      if (!modes.includes(entry.mode)) modes.push(entry.mode)
      const group = entry.mapping.conflict_group
      if (group && !conflictGroups.includes(group)) conflictGroups.push(group)
    }
    return { gateway, mappings, modes, conflictGroups }
  })
}

export function siteOptionLabel(gateway: OverlayGateway): string {
  const region = gateway.region?.trim()
  const peer = shortId(gateway.peer_id, 12)
  return region ? `${region} · ${peer}` : peer
}

export function siteOptions(gateways: OverlayGateway[]): SiteOption[] {
  return gateways.map((gateway) => ({
    value: gateway.peer_id,
    label: siteOptionLabel(gateway),
  }))
}

export function filterTargetsBySite(
  targets: OverlayTarget[],
  site?: string | null,
): OverlayTarget[] {
  if (!site) return targets
  return targets.filter((target) => target.gateway_peer_id === site)
}

// defaultTargetOwner preserves an existing owner; only a single registered
// site can be inferred for a legacy target or a new target.
export function defaultTargetOwner(
  gateways: OverlayGateway[],
  current?: string,
): string | undefined {
  if (current) return current
  return gateways.length === 1 ? gateways[0].peer_id : undefined
}

export function targetSiteLabel(target: OverlayTarget): string {
  const region = target.region?.trim()
  const peer = target.gateway_peer_id?.trim()
  if (region && peer) return `${region} · ${shortId(peer, 12)}`
  if (region) return region
  if (peer) return shortId(peer, 12)
  return ''
}

function prefixHost(value?: string): string {
  return (value ?? '').replace(/\/32$/, '')
}

// targetAccess reflects the center's recommendation. An unavailable target
// has no usable address even if a stale virtual_prefix was persisted. A
// pre-multi-site response has no recommendation; fall back to its virtual
// mapping because that is the only data path those centers serve.
export function targetAccess(target: OverlayTarget): TargetAccess {
  const unavailable =
    target.recommended_mode === 'unavailable' || Boolean(target.unavailable_reason)
  const mode: PrefixMode =
    target.recommended_mode === 'real'
      ? 'real'
      : target.recommended_mode === 'virtual' || target.virtual_prefix
        ? 'virtual'
        : 'real'
  let address = ''
  if (!unavailable) {
    address =
      target.recommended_address ||
      (mode === 'virtual' ? prefixHost(target.virtual_prefix) : prefixHost(target.real_prefix))
  }
  return { address, mode, unavailable }
}
