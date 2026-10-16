export function shortId(id: string, n = 14): string {
  return id.length > n ? id.slice(0, n) + '…' : id
}

export function relTime(ts: string): string {
  const s = (Date.now() - new Date(ts).getTime()) / 1000
  if (!Number.isFinite(s)) return ts
  if (s < 60) return `${Math.max(0, Math.round(s))} 秒前`
  if (s < 3600) return `${Math.round(s / 60)} 分钟前`
  if (s < 86400) return `${Math.round(s / 3600)} 小时前`
  return `${Math.round(s / 86400)} 天前`
}

export function fmtTime(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

export const ONLINE_SECS = 60

export function isOnline(ts: string): boolean {
  return (Date.now() - new Date(ts).getTime()) / 1000 < ONLINE_SECS
}
