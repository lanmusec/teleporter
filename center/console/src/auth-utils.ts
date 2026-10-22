import { ApiError } from './api'
import type { AuthUser, Network, NetworkAccess, UserRole } from './types'

const LOGIN_ERROR_TEXT: Record<string, string> = {
  invalid_credentials: '用户名或密码错误',
  account_disabled: '账号已被禁用，请联系系统管理员',
  locked: '尝试次数过多，请稍后重试',
  password_change_required: '请先修改初始密码',
}

// 认证错误一律给泛化提示，避免账号枚举；未知错误不向外透传后端原文。
export function loginErrorMessage(codeOrMessage: string): string {
  const key = codeOrMessage.trim().toLowerCase().replace(/\s+/g, '_')
  return LOGIN_ERROR_TEXT[key] ?? '登录失败，请稍后重试'
}

export function roleLabel(role?: UserRole | null): string {
  switch (role) {
    case 'admin':
      return '系统管理员'
    case 'user':
      return '普通用户'
    default:
      return '—'
  }
}

export function isSystemAdmin(user?: Pick<AuthUser, 'role'> | null): boolean {
  return user?.role === 'admin'
}

// 网络写权限：系统管理员或网络所有者；只读成员一律不可写。
export function canWriteNetwork(network?: Pick<Network, 'access'> | null): boolean {
  return network?.access === 'admin' || network?.access === 'owner'
}

export function networkAccessLabel(access?: NetworkAccess | null): string {
  switch (access) {
    case 'admin':
      return '管理员'
    case 'owner':
      return '所有者'
    case 'member':
      return '只读成员'
    default:
      return '—'
  }
}

export function apiErrorCode(err: unknown): string {
  if (!(err instanceof ApiError)) return ''
  return (err.code || '').trim().toLowerCase().replace(/\s+/g, '_')
}
