import { translate } from './i18n'
import type { Restriction } from './types'

const ERROR_KEYS: Record<string, string> = {
  invalid_credentials: 'errors.invalidCredentials',
  account_disabled: 'errors.accountDisabled',
  locked: 'errors.locked',
  password_change_required: 'errors.passwordChangeRequired',
  forbidden: 'errors.forbidden',
  not_found: 'errors.notFound',
  unauthorized: 'errors.unauthorized',
  invalid_json: 'errors.invalidJson',
  invalid_username: 'errors.invalidUsername',
  invalid_password: 'errors.invalidPassword',
  invalid_role: 'errors.invalidRole',
  invalid_user: 'errors.invalidUser',
  invalid_user_id: 'errors.invalidUserId',
  invalid_network: 'errors.invalidNetwork',
  invalid_member: 'errors.invalidMember',
  invalid_request: 'errors.invalidRequest',
  rate_limited: 'errors.rateLimited',
  storage_unavailable: 'errors.storageUnavailable',
  origin_mismatch: 'errors.originMismatch',
  user_exists: 'errors.userExists',
  username_taken: 'errors.userExists',
  user_not_found: 'errors.userNotFound',
  self_disable: 'errors.selfDisable',
  cannot_disable_self: 'errors.selfDisable',
  cannot_demote_self: 'errors.selfDisable',
  last_admin: 'errors.lastAdmin',
  last_admin_required: 'errors.lastAdmin',
  last_system_admin: 'errors.lastAdmin',
  cannot_disable_last_admin: 'errors.lastAdmin',
  cannot_demote_last_admin: 'errors.lastAdmin',
  network_exists: 'errors.networkExists',
  token_exists: 'errors.tokenExists',
  rule_not_found: 'errors.ruleNotFound',
  peer_not_found: 'errors.peerNotFound',
  peer_not_found_in_network: 'errors.peerNotFound',
  owner_remove: 'errors.ownerRemove',
  already_member: 'errors.alreadyMember',
  user_disabled: 'errors.userDisabled',
  member_not_found: 'errors.memberNotFound',
  username_required: 'errors.invalidUsername',
  invalid_limit: 'errors.invalidLimit',
  invalid_before_id: 'errors.invalidBeforeId',
  store_failure: 'errors.storeFailure',
  internal: 'errors.internal',
  network_required: 'errors.invalidRequest',
}

const ERROR_PREFIXES: ReadonlyArray<readonly [string, string]> = [
  ['network_not_empty', 'errors.networkNotEmpty'],
  ['invalid_json', 'errors.invalidJson'],
  ['invalid_format', 'errors.invalidFormat'],
  ['invalid_from', 'errors.invalidRange'],
  ['invalid_to', 'errors.invalidRange'],
  ['from_must_be_before_to', 'errors.invalidRange'],
]

function errorKeyFor(code: string): string | undefined {
  const exact = ERROR_KEYS[code]
  if (exact) return exact
  for (const [prefix, key] of ERROR_PREFIXES) {
    if (code.startsWith(prefix)) return key
  }
  return undefined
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
const PUBLIC_AUTH_PATHS = ['/v1/auth/local/login', '/v1/logout']

function isPublicAuthPath(path: string): boolean {
  return PUBLIC_AUTH_PATHS.some((p) => path === p || path.startsWith(p + '/'))
}

// 这些 401 是表单校验失败（如旧密码错误），不是会话失效，不应触发全局登出。
const AUTH_FAILURE_CODES = new Set([
  'invalid_credentials',
  'invalid_password',
  'wrong_password',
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
    const mappedKey = errorKeyFor(normalized)
    // 已知错误码优先本地化；未命中的服务端原文作为兜底。
    const msg = mappedKey
      ? translate(mappedKey)
      : payload?.message || payload?.error || `HTTP ${res.status}`
    if (res.status === 401 && !isPublicAuthPath(path) && !AUTH_FAILURE_CODES.has(normalized)) {
      unauthorizedHandler?.()
    }
    if (res.status === 403 && normalized === 'password_change_required') {
      restrictionHandler?.(normalized)
    }
    throw new ApiError(res.status, msg, code)
  }
  return data as T
}

export function enc(s: string): string {
  return encodeURIComponent(s)
}
