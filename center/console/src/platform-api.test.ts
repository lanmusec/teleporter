import { describe, expect, it, vi } from 'vitest'
import { ApiError } from './api'
import {
  adminGrantPayload,
  buildPlatformQuery,
  callWithStepUp,
  platformErrorMessage,
} from './platform-api'

function stepUpError() {
  return new ApiError(403, '需要重新进行平台二次验证', 'step_up_required')
}

describe('callWithStepUp', () => {
  it('passes through successful calls without step-up', async () => {
    const run = vi.fn().mockResolvedValue('ok')
    const requestStepUp = vi.fn()
    const onMfaRequired = vi.fn()

    await expect(callWithStepUp(run, { requestStepUp, onMfaRequired })).resolves.toBe('ok')
    expect(run).toHaveBeenCalledTimes(1)
    expect(requestStepUp).not.toHaveBeenCalled()
    expect(onMfaRequired).not.toHaveBeenCalled()
  })

  it('requests step-up on 403 step_up_required and retries once', async () => {
    let calls = 0
    const run = vi.fn(async () => {
      calls++
      if (calls === 1) throw stepUpError()
      return 42
    })
    const requestStepUp = vi.fn().mockResolvedValue(true)
    const onMfaRequired = vi.fn()

    await expect(callWithStepUp(run, { requestStepUp, onMfaRequired })).resolves.toBe(42)
    expect(requestStepUp).toHaveBeenCalledTimes(1)
    expect(run).toHaveBeenCalledTimes(2)
    expect(onMfaRequired).not.toHaveBeenCalled()
  })

  it('rethrows the original error when the user cancels step-up', async () => {
    const run = vi.fn().mockRejectedValue(stepUpError())
    const requestStepUp = vi.fn().mockResolvedValue(false)

    await expect(
      callWithStepUp(run, { requestStepUp, onMfaRequired: vi.fn() }),
    ).rejects.toMatchObject({ code: 'step_up_required' })
    expect(run).toHaveBeenCalledTimes(1)
  })

  it('does not loop when step-up is still required after retry', async () => {
    const run = vi.fn().mockRejectedValue(stepUpError())
    const requestStepUp = vi.fn().mockResolvedValue(true)

    await expect(
      callWithStepUp(run, { requestStepUp, onMfaRequired: vi.fn() }),
    ).rejects.toMatchObject({ code: 'step_up_required' })
    expect(requestStepUp).toHaveBeenCalledTimes(1)
    expect(run).toHaveBeenCalledTimes(2)
  })

  it('reports platform_mfa_required without opening step-up', async () => {
    const err = new ApiError(403, '平台管理员须先启用 TOTP', 'platform_mfa_required')
    const run = vi.fn().mockRejectedValue(err)
    const requestStepUp = vi.fn()
    const onMfaRequired = vi.fn()

    await expect(callWithStepUp(run, { requestStepUp, onMfaRequired })).rejects.toBe(err)
    expect(onMfaRequired).toHaveBeenCalledTimes(1)
    expect(requestStepUp).not.toHaveBeenCalled()
  })

  it('passes other errors through unchanged', async () => {
    const err = new ApiError(409, 'last', 'last_platform_admin')
    const run = vi.fn().mockRejectedValue(err)
    const requestStepUp = vi.fn()

    await expect(
      callWithStepUp(run, { requestStepUp, onMfaRequired: vi.fn() }),
    ).rejects.toBe(err)
    expect(requestStepUp).not.toHaveBeenCalled()
  })
})

describe('platform helpers', () => {
  it('builds query strings and keeps false booleans', () => {
    expect(
      buildPlatformQuery({ query: '', suspended: false, limit: 20, offset: undefined }),
    ).toBe('?suspended=false&limit=20')
    expect(buildPlatformQuery({})).toBe('')
  })

  it('parses admin grants by username or user id', () => {
    expect(adminGrantPayload('username', '  alice ')).toEqual({ username: 'alice' })
    expect(adminGrantPayload('user_id', '42')).toEqual({ user_id: 42 })
    expect(() => adminGrantPayload('user_id', '0')).toThrow('用户 ID 必须为正整数')
    expect(() => adminGrantPayload('user_id', 'abc')).toThrow('用户 ID 必须为正整数')
    expect(() => adminGrantPayload('username', '   ')).toThrow('请输入用户名或邮箱')
  })

  it('maps platform error codes to operator-facing text', () => {
    expect(
      platformErrorMessage(new ApiError(409, 'x', 'owner_teams_require_transfer')),
    ).toContain('移交团队所有权')
    expect(platformErrorMessage(new ApiError(409, 'x', 'last_platform_admin'))).toContain(
      '最后一个平台管理员',
    )
    expect(platformErrorMessage(new ApiError(404, 'not_found', 'not_found'))).toContain(
      '私有部署',
    )
    expect(platformErrorMessage(new ApiError(403, 'x', 'platform_admin_protected'))).toContain(
      '撤销其平台权限',
    )
    expect(platformErrorMessage(new ApiError(400, 'user not found', 'user not found'))).toBe(
      '用户不存在',
    )
    expect(platformErrorMessage(new Error('boom'))).toBe('boom')
  })
})
