import { translate } from './i18n'
import { ApiError } from './api'
import { apiErrorCode } from './auth-utils'

// 审计导出的公共封装：同源 Cookie 拉取 Blob、解析 Content-Disposition
// 文件名并触发下载；失败时把 JSON 错误体转成 ApiError，供调用方展示。
// 导出接口为流式响应，只有完整读取后才能区分成功与错误，因此先整体读取 Blob。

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

// format 固定带上；from/to/actor 等空值省略（与列表查询一致）。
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
  // 仅保留文件名部分，避免服务端/代理返回路径导致浏览器拒绝保存。
  const slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'))
  if (slash >= 0) name = name.slice(slash + 1)
  return name.replace(/[\u0000-\u001f]/g, '').trim()
}

// 解析 attachment 头：优先 RFC 5987 的 filename*=UTF-8''…，其次 filename="…"。
// 无法解析时返回空串，由调用方使用兜底文件名。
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
      // 非法百分号编码：退回原始值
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

// 导出失败响应：后端返回 {"error": "...", "message"?: "..."}；
// 代理层错误页等非 JSON 响应退回 HTTP 状态码。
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
  // 如 /v1/audit/export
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
  // 立即 revoke 在部分浏览器会取消下载，留一个 tick。
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

// 后端在导出超过 100000 行时设置 X-Audit-Truncated: true（同源可直接读取）。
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
  // 响应头在读取 Blob 前后均可用；先读再消费响应体。
  const truncated = (res.headers.get('X-Audit-Truncated') ?? '').trim().toLowerCase() === 'true'
  const blob = await res.blob()
  const filename =
    parseContentDispositionFilename(res.headers.get('Content-Disposition')) ||
    fallbackFilename ||
    `teleporter-audit-export.${format}`
  downloadImpl(blob, filename)
  return { blob, filename, truncated }
}
