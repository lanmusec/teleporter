import i18n, { normalizeLanguage } from './i18n'

export function shortId(id: string, n = 14): string {
  return id.length > n ? id.slice(0, n) + '…' : id
}

export function relTime(ts: string): string {
  const s = (Date.now() - new Date(ts).getTime()) / 1000
  if (!Number.isFinite(s)) return ts
  if (s < 60) return i18n.t('time.secondsAgo', { count: Math.max(0, Math.round(s)) })
  if (s < 3600) return i18n.t('time.minutesAgo', { count: Math.round(s / 60) })
  if (s < 86400) return i18n.t('time.hoursAgo', { count: Math.round(s / 3600) })
  return i18n.t('time.daysAgo', { count: Math.round(s / 86400) })
}

function language(): string {
  return normalizeLanguage(i18n.resolvedLanguage ?? i18n.language) ?? 'zh-CN'
}

export function fmtTime(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  if (language() !== 'zh-CN') {
    return new Intl.DateTimeFormat(language(), {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    }).format(d)
  }
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

export const ONLINE_SECS = 60

export function isOnline(ts: string): boolean {
  return (Date.now() - new Date(ts).getTime()) / 1000 < ONLINE_SECS
}
