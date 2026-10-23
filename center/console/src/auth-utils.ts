import { ApiError } from './api'
import type { AuthUser, Network, NetworkAccess, UserRole } from './types'

const LOGIN_ERROR_KEYS: Record<string, string> = {
  invalid_credentials: 'auth.invalidCredentials',
  account_disabled: 'auth.accountDisabled',
  locked: 'auth.locked',
  password_change_required: 'auth.passwordChangeRequired',
}

// 认证错误一律给泛化提示，避免账号枚举；未知错误不向外透传后端原文。
export function loginErrorKey(codeOrMessage: string): string {
  const key = codeOrMessage.trim().toLowerCase().replace(/\s+/g, '_')
  return LOGIN_ERROR_KEYS[key] ?? 'auth.loginFailed'
}

export function roleKey(role?: UserRole | null): string {
  switch (role) {
    case 'admin':
      return 'roles.admin'
    case 'user':
      return 'roles.user'
    default:
      return 'common.none'
  }
}

export function isSystemAdmin(user?: Pick<AuthUser, 'role'> | null): boolean {
  return user?.role === 'admin'
}

// 网络写权限：系统管理员或网络所有者；只读成员一律不可写。
export function canWriteNetwork(network?: Pick<Network, 'access'> | null): boolean {
  return network?.access === 'admin' || network?.access === 'owner'
}

export function networkAccessKey(access?: NetworkAccess | null): string {
  switch (access) {
    case 'admin':
      return 'access.admin'
    case 'owner':
      return 'access.owner'
    case 'member':
      return 'access.member'
    default:
      return 'common.none'
  }
}

export function apiErrorCode(err: unknown): string {
  if (!(err instanceof ApiError)) return ''
  return (err.code || '').trim().toLowerCase().replace(/\s+/g, '_')
}
