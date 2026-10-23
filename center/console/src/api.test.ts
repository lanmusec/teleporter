import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, setRestrictionHandler, setUnauthorizedHandler } from './api'
import i18n from './i18n'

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

beforeEach(async () => {
  await i18n.changeLanguage('zh-CN')
})

afterEach(() => {
  vi.unstubAllGlobals()
  setUnauthorizedHandler(null)
  setRestrictionHandler(null)
})

describe('api error handling', () => {
  it('403 password_change_required surfaces a banner but never logs out', async () => {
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
    ).rejects.toMatchObject({ status: 401, code: 'invalid_credentials' })
    expect(unauthorized).not.toHaveBeenCalled()

    mockFetch(401, { error: 'invalid_credentials' })
    await expect(
      api('/v1/auth/password', { method: 'PUT', body: '{}' }),
    ).rejects.toMatchObject({ status: 401 })
    expect(unauthorized).not.toHaveBeenCalled()
  })

  it('maps invalid credentials to a generic message', async () => {
    mockFetch(401, { error: 'invalid_credentials' })
    await expect(api('/v1/auth/local/login', { method: 'POST', body: '{}' })).rejects.toMatchObject({
      message: '用户名或密码错误',
    })
  })

  it('localizes known error codes in English', async () => {
    await i18n.changeLanguage('en')
    mockFetch(401, { error: 'invalid_credentials' })
    await expect(api('/v1/auth/local/login', { method: 'POST', body: '{}' })).rejects.toMatchObject({
      message: 'Incorrect username or password',
    })
  })

  it('prefers the localized code over a raw server message', async () => {
    await i18n.changeLanguage('en')
    mockFetch(409, { error: 'user_exists', message: '用户名已存在' })
    await expect(api('/v1/users', { method: 'POST', body: '{}' })).rejects.toMatchObject({
      message: 'Username already exists',
    })
  })
})
