import type { Restriction } from './types'

const ERROR_TEXT: Record<string, string> = {
  invalid_credentials: '邮箱/用户名或密码错误',
  totp_required: '需要动态验证码',
  account_disabled: '账号已被禁用',
  locked: '尝试次数过多，请稍后重试',
  email_unverified: '请先验证邮箱',
  password_change_required: '请先修改初始密码',
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public code = '',
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

let unauthorizedHandler: (() => void) | null = null
let restrictionHandler: ((code: Restriction) => void) | null = null

export function setUnauthorizedHandler(fn: (() => void) | null) {
  unauthorizedHandler = fn
}

export function setRestrictionHandler(fn: ((code: Restriction) => void) | null) {
  restrictionHandler = fn
}

// 这些端点 401 是正常的业务结果（登录失败等），不触发全局登出。
const PUBLIC_AUTH_PATHS = [
  '/v1/auth/methods',
  '/v1/auth/signup',
  '/v1/auth/verify-email',
  '/v1/auth/local/login',
  '/v1/auth/password/forgot',
  '/v1/auth/password/reset',
]

function isPublicAuthPath(path: string): boolean {
  return PUBLIC_AUTH_PATHS.some((p) => path === p || path.startsWith(p + '/'))
}

// 这些 401 是表单校验失败（如旧密码错误），不是会话失效，不应触发全局登出。
const AUTH_FAILURE_CODES = new Set([
  'invalid_credentials',
  'invalid_password',
  'wrong_password',
  'invalid_totp',
  'invalid_recovery_code',
])

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers ?? {}),
    },
  })
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      // 非 JSON 响应（如代理层错误页）
    }
  }
  if (!res.ok) {
    const payload = data as { error?: string; code?: string; message?: string } | null
    const code = payload?.code || payload?.error || ''
    const normalized = code.trim().toLowerCase().replace(/\s+/g, '_')
    const msg = payload?.message || ERROR_TEXT[code] || ERROR_TEXT[normalized] || payload?.error || `HTTP ${res.status}`
    if (res.status === 401 && !isPublicAuthPath(path) && !AUTH_FAILURE_CODES.has(normalized)) {
      unauthorizedHandler?.()
    }
    if (res.status === 403 && (normalized === 'email_unverified' || normalized === 'password_change_required')) {
      restrictionHandler?.(normalized)
    }
    throw new ApiError(res.status, msg, code)
  }
  return data as T
}

export function enc(s: string): string {
  return encodeURIComponent(s)
}
