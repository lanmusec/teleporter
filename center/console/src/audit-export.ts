import { translate } from './i18n'
import { ApiError } from './api'
import { apiErrorCode } from './auth-utils'

// Shared audit-export wrapper: fetch the Blob with same-origin cookies, parse the
// Content-Disposition filename and trigger the download; on failure, convert the JSON
// error body into an ApiError for the caller. The export endpoint streams, so success
// and error can only be distinguished after a full read; read the whole Blob first.

export type AuditExportFormat = 'jsonl' | 'csv'
export type QueryValue = string | number | boolean | undefined | null

export function buildQuery(params: Record<string, QueryValue>): string {
  const q = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    q.set(key, String(value))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

// format is always included; empty from/to/actor values are omitted (matching the list query).
export function buildAuditExportQuery(
  format: AuditExportFormat,
  params: Record<string, QueryValue> = {},
): string {
  return buildQuery({ format, ...params })
}

function sanitizeFilename(raw: string): string {
  let name = raw.trim()
  if (
    (name.startsWith('"') && name.endsWith('"')) ||
    (name.startsWith("'") && name.endsWith("'"))
  ) {
    name = name.slice(1, -1)
  }
  // Keep only the filename part so a server/proxy-supplied path does not make the browser refuse the save.
  const slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'))
  if (slash >= 0) name = name.slice(slash + 1)
  return name.replace(/[\u0000-\u001f]/g, '').trim()
}

// Parse the attachment header: prefer RFC 5987 filename*=UTF-8''..., then filename="...".
// Returns an empty string when unparseable so the caller can use a fallback filename.
export function parseContentDispositionFilename(header: string | null | undefined): string {
  if (!header) return ''
  const extended = /filename\*\s*=\s*([^;]+)/i.exec(header)
  if (extended) {
    const quoted = extended[1].trim().replace(/^["']|["']$/g, '')
    const parts = quoted.split("'")
    const encoded = parts.length >= 3 ? parts.slice(2).join("'") : quoted
    let decoded = encoded
    try {
      decoded = decodeURIComponent(encoded)
    } catch {
      // Invalid percent-encoding: fall back to the raw value
    }
    const name = sanitizeFilename(decoded)
    if (name) return name
  }
  const plain = /filename\s*=\s*("([^"]*)"|'([^']*)'|([^;]+))/i.exec(header)
  if (!plain) return ''
  return sanitizeFilename(plain[2] ?? plain[3] ?? plain[4] ?? '')
}

interface ExportErrorBody {
  error?: string
  code?: string
  message?: string
}

// Export failure response: the backend returns {"error": "...", "message"?: "..."};
// non-JSON responses such as proxy error pages fall back to the HTTP status code.
export function parseAuditExportError(status: number, body: string): ApiError {
  let data: ExportErrorBody | null = null
  if (body) {
    try {
      data = JSON.parse(body) as ExportErrorBody
    } catch {
      data = null
    }
  }
  const code = data?.code || data?.error || ''
  const message = data?.message || data?.error || `HTTP ${status}`
  return new ApiError(status, message, code)
}

const EXPORT_ERROR_KEYS: Record<string, string> = {
  unauthorized: 'audit.errors.unauthorized',
  forbidden: 'audit.errors.exportForbidden',
  not_found: 'audit.errors.exportNotFound',
}

export function auditExportErrorMessage(err: unknown): string {
  const key = EXPORT_ERROR_KEYS[apiErrorCode(err)]
  if (key) return translate(key)
  return (err as Error)?.message || translate('audit.errors.exportFailed')
}

export interface AuditExportRequest {
  // e.g. /v1/audit/export
  path: string
  format: AuditExportFormat
  params?: Record<string, QueryValue>
  fallbackFilename?: string
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.rel = 'noopener'
  a.style.display = 'none'
  document.body.appendChild(a)
  a.click()
  a.remove()
  // Revoking immediately cancels the download in some browsers; wait one tick.
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

// The backend sets X-Audit-Truncated: true when an export exceeds 100000 rows (readable directly on the same origin).
export function auditExportTruncatedWarning(): string {
  return translate('audit.errors.truncated')
}

export interface AuditExportResult {
  blob: Blob
  filename: string
  truncated: boolean
}

export async function downloadAuditExport(
  { path, format, params, fallbackFilename }: AuditExportRequest,
  fetchImpl: typeof fetch = fetch,
  downloadImpl: (blob: Blob, filename: string) => void = triggerBlobDownload,
): Promise<AuditExportResult> {
  const res = await fetchImpl(path + buildAuditExportQuery(format, params), {
    method: 'GET',
    credentials: 'same-origin',
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw parseAuditExportError(res.status, text)
  }
  // Headers are available before or after reading the Blob; read them first, then consume the body.
  const truncated = (res.headers.get('X-Audit-Truncated') ?? '').trim().toLowerCase() === 'true'
  const blob = await res.blob()
  const filename =
    parseContentDispositionFilename(res.headers.get('Content-Disposition')) ||
    fallbackFilename ||
    `teleporter-audit-export.${format}`
  downloadImpl(blob, filename)
  return { blob, filename, truncated }
}
