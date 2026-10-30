import { ApiError } from './api'
import type { AuthUser, Network, NetworkAccess, UserRole } from './types'

const LOGIN_ERROR_KEYS: Record<string, string> = {
  invalid_credentials: 'auth.invalidCredentials',
  account_disabled: 'auth.accountDisabled',
  locked: 'auth.locked',
  password_change_required: 'auth.passwordChangeRequired',
}

// Always return a generic authentication error to prevent account enumeration; never expose raw backend text for unknown errors.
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

// Network write access: system administrator or network owner; read-only members can never write.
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
