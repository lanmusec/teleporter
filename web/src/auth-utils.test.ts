import { describe, expect, it } from 'vitest'
import { ApiError } from './api'
import {
  canAdmin,
  canOperate,
  isCurrentMember,
  isOwnerRole,
  isT2Unavailable,
  loginErrorMessage,
  normalizeMember,
  parseFragmentToken,
  roleLabel,
} from './auth-utils'

describe('parseFragmentToken', () => {
  it('reads a raw token from the fragment', () => {
    expect(parseFragmentToken('#abc123')).toBe('abc123')
  })
  it('reads token= from the fragment and decodes it', () => {
    expect(parseFragmentToken('#token=abc%2D123')).toBe('abc-123')
    expect(parseFragmentToken('#token=abc&x=1')).toBe('abc')
  })
  it('returns empty for missing fragment', () => {
    expect(parseFragmentToken('')).toBe('')
    expect(parseFragmentToken('#')).toBe('')
  })
  it('keeps malformed percent-encoding as-is', () => {
    expect(parseFragmentToken('#%ZZ')).toBe('%ZZ')
  })
})

describe('loginErrorMessage', () => {
  it('maps known error codes generically', () => {
    expect(loginErrorMessage('invalid_credentials')).toBe('邮箱/用户名或密码错误')
    expect(loginErrorMessage('invalid credentials')).toBe('邮箱/用户名或密码错误')
    expect(loginErrorMessage('account_disabled')).toBe('账号已被禁用，请联系管理员')
  })
  it('does not leak unknown server messages', () => {
    expect(loginErrorMessage('user bob does not exist')).toBe('登录失败，请稍后重试')
  })
})

describe('role helpers', () => {
  it('labels roles', () => {
    expect(roleLabel('owner')).toBe('主管理员')
    expect(roleLabel('viewer')).toBe('只读')
    expect(roleLabel(null)).toBe('—')
  })
  it('gates write and admin capabilities', () => {
    expect(isOwnerRole('owner')).toBe(true)
    expect(isOwnerRole('admin')).toBe(false)
    expect(canOperate('operator')).toBe(true)
    expect(canOperate('viewer')).toBe(false)
    expect(canAdmin('admin')).toBe(true)
    expect(canAdmin('operator')).toBe(false)
  })
})

describe('normalizeMember', () => {
  it('accepts flat member rows', () => {
    expect(
      normalizeMember({ user_id: 7, username: 'alice', role: 'owner', disabled: false }),
    ).toMatchObject({ user_id: 7, username: 'alice', role: 'owner', disabled: false })
  })
  it('accepts nested user rows and id fallback', () => {
    expect(
      normalizeMember({ id: 9, role: 'operator', user: { username: 'bob', email: 'b@x.io' } }),
    ).toMatchObject({ user_id: 9, username: 'bob', email: 'b@x.io', role: 'operator' })
  })
  it('coerces numeric string ids from either shape', () => {
    expect(normalizeMember({ user_id: '7', username: 'alice' }).user_id).toBe(7)
    expect(normalizeMember({ user: { id: '9', username: 'bob' } }).user_id).toBe(9)
    expect(normalizeMember({ user_id: 'bad', username: 'eve' }).user_id).toBe(0)
  })
})

describe('isCurrentMember', () => {
  it('matches a flat normalized member by id', () => {
    const m = normalizeMember({ user_id: 7, username: 'alice', role: 'owner' })
    expect(isCurrentMember(m, { id: 7, username: 'alice' })).toBe(true)
  })
  it('matches nested members and falls back to username when id is missing', () => {
    const m = normalizeMember({ role: 'viewer', user: { username: 'bob' } })
    expect(m.user_id).toBe(0)
    expect(isCurrentMember(m, { id: 9, username: 'bob' })).toBe(true)
  })
  it('rejects other members and missing users', () => {
    const m = normalizeMember({ user_id: 3, username: 'carol' })
    expect(isCurrentMember(m, { id: 9, username: 'bob' })).toBe(false)
    expect(isCurrentMember(m, null)).toBe(false)
  })
})

describe('isT2Unavailable', () => {
  it('treats 404/405/501 as not-yet-implemented', () => {
    expect(isT2Unavailable(new ApiError(404, 'not found'))).toBe(true)
    expect(isT2Unavailable(new ApiError(501, 'not implemented'))).toBe(true)
    expect(isT2Unavailable(new ApiError(403, 'forbidden'))).toBe(false)
    expect(isT2Unavailable(new Error('boom'))).toBe(false)
  })
})
