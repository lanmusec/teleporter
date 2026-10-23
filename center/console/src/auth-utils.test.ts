import { describe, expect, it } from 'vitest'
import { ApiError } from './api'
import {
  apiErrorCode,
  canWriteNetwork,
  isSystemAdmin,
  loginErrorKey,
  networkAccessKey,
  roleKey,
} from './auth-utils'

describe('loginErrorKey', () => {
  it('maps known error codes generically', () => {
    expect(loginErrorKey('invalid_credentials')).toBe('auth.invalidCredentials')
    expect(loginErrorKey('invalid credentials')).toBe('auth.invalidCredentials')
    expect(loginErrorKey('account_disabled')).toBe('auth.accountDisabled')
    expect(loginErrorKey('locked')).toBe('auth.locked')
    expect(loginErrorKey('password_change_required')).toBe('auth.passwordChangeRequired')
  })
  it('does not leak unknown server messages', () => {
    expect(loginErrorKey('user bob does not exist')).toBe('auth.loginFailed')
  })
})

describe('role helpers', () => {
  it('maps global roles', () => {
    expect(roleKey('admin')).toBe('roles.admin')
    expect(roleKey('user')).toBe('roles.user')
    expect(roleKey(null)).toBe('common.none')
    expect(roleKey(undefined)).toBe('common.none')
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

  it('maps network access labels', () => {
    expect(networkAccessKey('admin')).toBe('access.admin')
    expect(networkAccessKey('owner')).toBe('access.owner')
    expect(networkAccessKey('member')).toBe('access.member')
    expect(networkAccessKey(null)).toBe('common.none')
  })
})

describe('apiErrorCode', () => {
  it('normalizes API error codes', () => {
    expect(apiErrorCode(new ApiError(409, 'x', 'last_admin'))).toBe('last_admin')
    expect(apiErrorCode(new ApiError(400, 'x', ' Invalid Role '))).toBe('invalid_role')
    expect(apiErrorCode(new Error('boom'))).toBe('')
  })
})
