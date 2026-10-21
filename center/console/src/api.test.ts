import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, setRestrictionHandler, setUnauthorizedHandler } from './api'

function mockFetch(status: number, body: unknown) {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue(
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      }),
    ),
  )
}

afterEach(() => {
  vi.unstubAllGlobals()
  setUnauthorizedHandler(null)
  setRestrictionHandler(null)
})

describe('api error handling', () => {
  it('403 email_unverified surfaces a banner but never logs out', async () => {
    mockFetch(403, { error: 'email_unverified' })
    const unauthorized = vi.fn()
    const restriction = vi.fn()
    setUnauthorizedHandler(unauthorized)
    setRestrictionHandler(restriction)

    await expect(api('/v1/networks')).rejects.toMatchObject({
      status: 403,
      code: 'email_unverified',
      message: '请先验证邮箱',
    })
    expect(restriction).toHaveBeenCalledWith('email_unverified')
    expect(unauthorized).not.toHaveBeenCalled()
  })

  it('403 password_change_required surfaces a banner', async () => {
    mockFetch(403, { error: 'password_change_required' })
    const unauthorized = vi.fn()
    const restriction = vi.fn()
    setUnauthorizedHandler(unauthorized)
    setRestrictionHandler(restriction)

    await expect(api('/v1/networks')).rejects.toMatchObject({ status: 403 })
    expect(restriction).toHaveBeenCalledWith('password_change_required')
    expect(unauthorized).not.toHaveBeenCalled()
  })

  it('401 on a protected endpoint triggers logout handling', async () => {
    mockFetch(401, { error: 'unauthorized' })
    const unauthorized = vi.fn()
    setUnauthorizedHandler(unauthorized)

    await expect(api('/v1/networks')).rejects.toMatchObject({ status: 401 })
    expect(unauthorized).toHaveBeenCalledTimes(1)
  })

  it('401 on login/self password is a form error, not session expiry', async () => {
    const unauthorized = vi.fn()
    setUnauthorizedHandler(unauthorized)

    mockFetch(401, { error: 'invalid_credentials' })
    await expect(
      api('/v1/auth/local/login', { method: 'POST', body: '{}' }),
    ).rejects.toMatchObject({ status: 401 })
    expect(unauthorized).not.toHaveBeenCalled()

    mockFetch(401, { error: 'invalid_credentials' })
    await expect(
      api('/v1/auth/password', { method: 'PUT', body: '{}' }),
    ).rejects.toMatchObject({ status: 401 })
    expect(unauthorized).not.toHaveBeenCalled()
  })
})
