import { describe, expect, it } from 'vitest'
import { ApiError } from './api'
import {
  apiErrorCode,
  canWriteNetwork,
  isSystemAdmin,
  loginErrorMessage,
  networkAccessLabel,
  roleLabel,
} from './auth-utils'

describe('loginErrorMessage', () => {
  it('maps known error codes generically', () => {
    expect(loginErrorMessage('invalid_credentials')).toBe('用户名或密码错误')
    expect(loginErrorMessage('invalid credentials')).toBe('用户名或密码错误')
    expect(loginErrorMessage('account_disabled')).toBe('账号已被禁用，请联系系统管理员')
    expect(loginErrorMessage('locked')).toContain('稍后重试')
  })
  it('does not leak unknown server messages', () => {
    expect(loginErrorMessage('user bob does not exist')).toBe('登录失败，请稍后重试')
  })
})

describe('role helpers', () => {
  it('labels global roles', () => {
    expect(roleLabel('admin')).toBe('系统管理员')
    expect(roleLabel('user')).toBe('普通用户')
    expect(roleLabel(null)).toBe('—')
    expect(roleLabel(undefined)).toBe('—')
  })

  it('identifies system administrators', () => {
    expect(isSystemAdmin({ role: 'admin' })).toBe(true)
    expect(isSystemAdmin({ role: 'user' })).toBe(false)
    expect(isSystemAdmin(null)).toBe(false)
    expect(isSystemAdmin(undefined)).toBe(false)
  })

  it('gates network writes on owner/admin access', () => {
    expect(canWriteNetwork({ access: 'admin' })).toBe(true)
    expect(canWriteNetwork({ access: 'owner' })).toBe(true)
    expect(canWriteNetwork({ access: 'member' })).toBe(false)
    expect(canWriteNetwork(null)).toBe(false)
    expect(canWriteNetwork(undefined)).toBe(false)
  })

  it('labels network access', () => {
    expect(networkAccessLabel('admin')).toBe('管理员')
    expect(networkAccessLabel('owner')).toBe('所有者')
    expect(networkAccessLabel('member')).toBe('只读成员')
    expect(networkAccessLabel(null)).toBe('—')
  })
})

describe('apiErrorCode', () => {
  it('normalizes API error codes', () => {
    expect(apiErrorCode(new ApiError(409, 'x', 'last_admin'))).toBe('last_admin')
    expect(apiErrorCode(new ApiError(400, 'x', ' Invalid Role '))).toBe('invalid_role')
    expect(apiErrorCode(new Error('boom'))).toBe('')
  })
})
