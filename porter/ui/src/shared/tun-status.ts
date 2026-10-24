import { translate, type Language, type MessageKey } from './i18n'
import type { TunPhase, TunState, TunWarning } from './tun'

const PHASE_KEYS: Record<TunPhase, MessageKey> = {
  unsupported: 'tun.phase.unsupported',
  disabled: 'tun.phase.disabled',
  pending: 'tun.phase.pending',
  installing: 'tun.phase.installing',
  applying: 'tun.phase.applying',
  active: 'tun.phase.active',
  restoring: 'tun.phase.restoring',
  suspended: 'tun.phase.suspended',
  conflict: 'tun.phase.conflict',
  error: 'tun.phase.error',
}

export function tunPhaseText(phase: TunPhase, language: Language): string {
  return translate(language, PHASE_KEYS[phase] ?? 'tun.phase.error')
}

/** Phase label, or the controller-provided (already localized) detail when present. */
export function tunStatusText(state: TunState, language: Language): string {
  return state.message || tunPhaseText(state.phase, language)
}

export function tunPhaseTone(phase: TunPhase): 'ok' | 'busy' | 'bad' | 'idle' {
  if (phase === 'active') return 'ok'
  if (phase === 'conflict' || phase === 'error') return 'bad'
  if (phase === 'pending' || phase === 'installing' || phase === 'applying' || phase === 'restoring') {
    return 'busy'
  }
  if (phase === 'suspended') return 'busy'
  return 'idle'
}

export function tunWarningText(warning: TunWarning, language: Language): string {
  switch (warning.code) {
    case 'egressSkipped':
      return translate(language, 'tun.warning.egressSkipped', { detail: warning.detail ?? '' })
    case 'egressLimit':
      return translate(language, 'tun.warning.egressLimit', { detail: warning.detail ?? '' })
    case 'udpSingleGateway':
      return translate(language, 'tun.warning.udpSingleGateway')
    default:
      return translate(language, 'tun.warning.unknown', {
        detail: warning.detail ? `${warning.code}: ${warning.detail}` : warning.code,
      })
  }
}
