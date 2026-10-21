import { describe, expect, it } from 'vitest'
import { ApiError } from './api'
import {
  apiErrorCode,
  canAdmin,
  canOperate,
  inviteAcceptErrorMessage,
  inviteCreateErrorMessage,
  inviteLink,
  inviteRoleOptions,
  isCurrentMember,
  isOwnerRole,
  landingPath,
  loginErrorMessage,
  normalizeMember,
  oidcErrorMessage,
  parseFragmentToken,
  recoveryCodesText,
  roleLabel,
} from './auth-utils'
import type { AuthResponse } from './types'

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

describe('oidcErrorMessage', () => {
  it('maps all callback error codes to non-empty friendly text', () => {
    for (const code of [
      'invalid_state',
      'idp_error',
      'token_exchange',
      'invalid_token',
      'email_unverified',
      'not_provisioned',
      'account_exists',
      'disabled',
      'link_conflict',
      'internal',
    ]) {
      expect(oidcErrorMessage(code)).not.toBe('')
    }
  })
  it('guides account_exists to local login + binding', () => {
    expect(oidcErrorMessage('account_exists')).toContain('本地账号登录')
    expect(oidcErrorMessage('account_exists')).toContain('绑定企业账号')
  })
  it('maps provisioning and verification failures', () => {
    expect(oidcErrorMessage('not_provisioned')).toContain('开通')
    expect(oidcErrorMessage('email_unverified')).toContain('邮箱')
    expect(oidcErrorMessage('link_conflict')).toContain('已绑定')
  })
  it('normalizes spacing and handles empty/unknown codes generically', () => {
    expect(oidcErrorMessage(' account exists ')).toContain('本地账号登录')
    expect(oidcErrorMessage('')).toBe('')
    expect(oidcErrorMessage(null)).toBe('')
    expect(oidcErrorMessage('unknown_code')).toBe('企业登录失败，请稍后重试')
  })
})

describe('landingPath', () => {
  const team = { id: 7, name: 'ops', kind: 'org' as const, role: 'owner' as const }

  it('routes platform admins without an active team to /platform', () => {
    expect(landingPath({ platform_admin: true }, null)).toBe('/platform')
    expect(landingPath({ platform_admin: true }, undefined)).toBe('/platform')
  })

  it('keeps tenant users and team-backed admins on the tenant home', () => {
    expect(landingPath({ platform_admin: false }, null)).toBe('/')
    expect(landingPath(null, null)).toBe('/')
    expect(landingPath(undefined, undefined)).toBe('/')
    expect(landingPath({ platform_admin: true }, team)).toBe('/')
  })

  it('accepts an AuthResponse whose active_team is null and teams is omitted', () => {
    const res: AuthResponse = {
      user: {
        id: 1,
        username: 'admin',
        email_verified: true,
        must_change_password: false,
        platform_admin: true,
      },
      active_team: null,
    }
    expect(res.teams).toBeUndefined()
    expect(landingPath(res.user, res.active_team)).toBe('/platform')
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

describe('invite helpers', () => {
  it('caps assignable invite roles by actor role and never includes owner', () => {
    expect(inviteRoleOptions('owner')).toEqual(['admin', 'operator', 'viewer'])
    expect(inviteRoleOptions('admin')).toEqual(['operator', 'viewer'])
    expect(inviteRoleOptions('operator')).toEqual([])
    expect(inviteRoleOptions('viewer')).toEqual([])
    expect(inviteRoleOptions(null)).toEqual([])
    for (const r of ['owner', 'admin'] as const) {
      expect(inviteRoleOptions(r)).not.toContain('owner')
    }
  })

  it('builds fragment invite links', () => {
    expect(inviteLink('abc', 'https://console.example')).toBe('https://console.example/invite#abc')
    expect(inviteLink('a b')).toBe('/invite#a b')
  })

  it('maps create/accept errors including limits and terminal states', () => {
    expect(apiErrorCode(new ApiError(409, 'x', 'limit_exceeded'))).toBe('limit_exceeded')
    expect(inviteCreateErrorMessage(new ApiError(409, 'x', 'limit_exceeded'))).toContain('20')
    expect(inviteCreateErrorMessage(new ApiError(400, 'x', 'invalid_role'))).toContain('admin')
    expect(inviteAcceptErrorMessage(new ApiError(400, 'x', 'invalid_token'))).toContain('无效')
    expect(inviteAcceptErrorMessage(new ApiError(400, 'x', 'invite_expired'))).toContain('过期')
    expect(inviteAcceptErrorMessage(new ApiError(400, 'x', 'uses_exhausted'))).toContain('用尽')
    expect(inviteAcceptErrorMessage(new ApiError(409, 'x', 'limit_exceeded'))).toContain('上限')
    expect(inviteAcceptErrorMessage(new ApiError(500, '服务器繁忙'))).toBe('服务器繁忙')
  })

  it('formats recovery codes for offline storage', () => {
    const text = recoveryCodesText(['A1', 'B2'], 'alice')
    expect(text).toContain('alice')
    expect(text).toContain('A1')
    expect(text).toContain('B2')
    expect(text).toContain('一次')
  })
})
