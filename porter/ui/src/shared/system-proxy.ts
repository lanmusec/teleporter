import { translate, type Language } from './i18n'
import type { SystemProxyState } from './types'

/** 托盘/概览共用的系统代理状态文案。 */
export function systemProxyStatusText(state: SystemProxyState, language: Language = 'zh-CN'): string {
  switch (state.phase) {
    case 'active':
      return translate(language, 'proxyPhase.active')
    case 'installing':
      return translate(language, 'proxyPhase.installing')
    case 'enabling':
      return translate(language, 'proxyPhase.enabling')
    case 'restoring':
      return translate(language, 'proxyPhase.restoring')
    case 'pending':
      return translate(language, state.desired ? 'proxyPhase.pending' : 'proxyPhase.disabled')
    case 'conflict':
      return translate(language, 'proxyPhase.conflict')
    case 'error':
      return translate(language, 'proxyPhase.error')
    case 'unsupported':
      return translate(language, 'proxyPhase.unsupported')
    case 'suppressed':
      return translate(language, 'proxyPhase.suppressed')
    default:
      return translate(language, 'proxyPhase.disabled')
  }
}
