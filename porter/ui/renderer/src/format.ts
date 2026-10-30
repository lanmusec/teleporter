import { translate, type Language } from '../../src/shared/i18n'

const LOCALES: Record<Language, string> = {
  'zh-CN': 'zh-CN',
  en: 'en-US',
}

export function bytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(v >= 10 || i === 0 ? 0 : 1)} ${units[i]}`
}

export function shortID(id: string, keep = 14): string {
  if (!id) return '—'
  if (id.length <= keep * 2 + 1) return id
  return `${id.slice(0, keep)}…${id.slice(-6)}`
}

export function relTime(ms?: number, language: Language = 'zh-CN'): string {
  if (!ms) return '—'
  const delta = Date.now() - ms
  if (delta < 0) return timeOf(ms, language)
  const sec = Math.floor(delta / 1000)
  if (sec < 60) return translate(language, 'format.agoSeconds', { value: sec })
  const min = Math.floor(sec / 60)
  if (min < 60) return translate(language, 'format.agoMinutes', { value: min })
  const hr = Math.floor(min / 60)
  if (hr < 24) return translate(language, 'format.agoHours', { value: hr })
  return translate(language, 'format.agoDays', { value: Math.floor(hr / 24) })
}

export function timeOf(ms?: number, language: Language = 'zh-CN'): string {
  if (!ms) return '—'
  return new Date(ms).toLocaleString(LOCALES[language], { hour12: false })
}

export function expiry(ms?: number, language: Language = 'zh-CN'): string {
  if (!ms) return '—'
  return new Date(ms * 1000).toLocaleString(LOCALES[language], { hour12: false })
}

/** Formats the credential expiry time (in seconds) as a remaining duration. */
export function remainingUntil(
  unixSeconds?: number,
  now = Date.now(),
  language: Language = 'zh-CN',
): string {
  if (!unixSeconds) return '—'
  const delta = unixSeconds * 1000 - now
  if (delta <= 0) return translate(language, 'format.expired')
  const min = Math.ceil(delta / 60_000)
  if (min < 60) return `${min}m`
  const hr = Math.floor(min / 60)
  const mins = min % 60
  if (hr < 24) return mins ? `${hr}h ${mins}m` : `${hr}h`
  const days = Math.floor(hr / 24)
  const hours = hr % 24
  return hours ? `${days}d ${hours}h` : `${days}d`
}
