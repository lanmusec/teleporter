import { afterEach, describe, expect, it, vi } from 'vitest'
import { DEFAULT_SETTINGS } from '../shared/defaults'
import { autoUnlockDelayMs, EngineManager, unlockRetryable } from './engine-manager'
import { EngineRPCError } from './engine-rpc'
import type { SecureStore, StoredIdentity } from './secure-store'
import type { SettingsStore } from './settings'
import type { EngineStatus } from '../shared/types'

const identity: StoredIdentity = {
  center: '/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWTest',
  deviceName: 'test-device',
  deviceKey: 'device-key',
  credential: 'credential',
  centerPublicKey: 'center-public-key',
}

const onlineStatus: EngineStatus = { state: 'online', traffic_up: 0, traffic_down: 0 }

function retryManager(): {
  manager: EngineManager
  updateCredential: ReturnType<typeof vi.fn>
} {
  const updateCredential = vi.fn()
  const secure = {
    load: async () => identity,
    updateCredential,
    clear: vi.fn(),
  } as unknown as SecureStore
  const settings = {
    load: () => ({ ...DEFAULT_SETTINGS, center: identity.center }),
    save: vi.fn(),
  } as unknown as SettingsStore
  const manager = new EngineManager({
    userDataDir: '/tmp',
    appVersion: 'test',
    enginePath: '/nonexistent',
    settings,
    secure,
    getHelper: () => null,
  })
  // requestUnlock is mocked in these tests; mark the control channel usable so
  // retryAutoUnlock reaches it.
  ;(manager as unknown as { rpc: unknown }).rpc = { connected: true }
  return { manager, updateCredential }
}

describe('EngineManager.identity', () => {
  it('reports sign-in state from the stored credential', async () => {
    const { manager } = retryManager()
    await manager.init()

    expect(manager.isSignedIn()).toBe(true)
    expect(manager.identity()).toMatchObject({
      center: identity.center,
      deviceName: identity.deviceName,
      loggedIn: true,
    })
  })
})

describe('EngineManager.logout', () => {
  it('keeps the installation key and removes the login state', async () => {
    const save = vi.fn()
    const clear = vi.fn()
    const secure = {
      load: vi.fn(async () => identity),
      save,
      updateCredential: vi.fn(),
      clear,
    } as unknown as SecureStore
    const settings = {
      load: () => ({ ...DEFAULT_SETTINGS }),
      save: vi.fn(),
    } as unknown as SettingsStore
    const manager = new EngineManager({
      userDataDir: '/tmp',
      appVersion: 'test',
      enginePath: '/nonexistent',
      settings,
      secure,
      getHelper: () => null,
    })
    const stop = vi.spyOn(manager, 'stop').mockResolvedValue(undefined)

    await manager.logout()

    expect(stop).toHaveBeenCalledTimes(1)
    expect(save).toHaveBeenCalledWith({ deviceKey: 'device-key', deviceName: 'test-device' })
    expect(clear).not.toHaveBeenCalled()
    expect(stop.mock.invocationCallOrder[0]).toBeLessThan(save.mock.invocationCallOrder[0])
    expect(manager.getStatus()).toEqual({ state: 'stopped', traffic_up: 0, traffic_down: 0 })
    expect(manager.isSignedIn()).toBe(false)
    expect(manager.identity()).toMatchObject({ deviceName: 'test-device', loggedIn: false })
    expect(manager.getLogs().map((entry) => entry.message)).toContain(
      'local device identity retained',
    )
  })
})

describe('automatic unlock retry', () => {
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('uses exponential backoff capped at 30s', () => {
    expect([1, 2, 3, 4, 5, 10, 20].map(autoUnlockDelayMs)).toEqual([
      2000, 4000, 8000, 16000, 30000, 30000, 30000,
    ])
  })

  it('only retries transient failures', () => {
    expect(unlockRetryable(new Error('network down'))).toBe(true)
    expect(unlockRetryable(new EngineRPCError('center_unreachable', 'timeout'))).toBe(true)
    expect(unlockRetryable(new EngineRPCError('unauthorized', 'revoked'))).toBe(false)
    expect(unlockRetryable(new EngineRPCError('credential_expired', 'expired'))).toBe(false)
    expect(unlockRetryable(new EngineRPCError('engine_not_running', 'gone'))).toBe(false)
    expect(unlockRetryable(new EngineRPCError('session_superseded', 'superseded'))).toBe(false)
  })

  it('recovers from a transient startup failure', async () => {
    vi.useFakeTimers()
    const { manager, updateCredential } = retryManager()
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockRejectedValueOnce(new EngineRPCError('center_unreachable', 'stream negotiation timed out'))
      .mockResolvedValueOnce({ status: onlineStatus, credential: 'refreshed-credential' })

    await (manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> })
      .unlockWithIdentity(identity)
    expect(manager.getStatus().state).toBe('error')
    expect(manager.getStatus().last_error).toContain('stream negotiation timed out')
    expect(requestUnlock).toHaveBeenCalledTimes(1)
    expect(
      manager.getLogs().some((entry) => entry.message.startsWith('unlock failed (center_unreachable)')),
    ).toBe(true)
    expect(
      manager.getLogs().some((entry) => entry.message.includes('automatic reconnect scheduled')),
    ).toBe(true)

    await vi.advanceTimersByTimeAsync(autoUnlockDelayMs(1))
    for (let i = 0; i < 10 && manager.getStatus().state !== 'online'; i++) await Promise.resolve()

    expect(requestUnlock).toHaveBeenCalledTimes(2)
    expect(manager.getStatus().state).toBe('online')
    expect(updateCredential).toHaveBeenCalledWith('refreshed-credential')
    expect(
      manager.getLogs().some((entry) => entry.message.includes('automatic reconnect succeeded')),
    ).toBe(true)
  })

  it('does not retry authorization failures', async () => {
    vi.useFakeTimers()
    const { manager } = retryManager()
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockRejectedValue(new EngineRPCError('unauthorized', 'device revoked'))

    await (manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> })
      .unlockWithIdentity(identity)
    expect(manager.getStatus().state).toBe('unauthorized')
    await vi.advanceTimersByTimeAsync(autoUnlockDelayMs(5))
    expect(requestUnlock).toHaveBeenCalledTimes(1)
  })

  it('treats a superseded session as a terminal authorization failure', async () => {
    vi.useFakeTimers()
    const { manager } = retryManager()
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockRejectedValue(new EngineRPCError('session_superseded', 'replaced'))

    await (manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> })
      .unlockWithIdentity(identity)

    expect(manager.getStatus()).toMatchObject({
      state: 'unauthorized',
      last_error: '该设备已在其他位置登录，会话已被替换',
    })
    await vi.advanceTimersByTimeAsync(autoUnlockDelayMs(5))
    expect(requestUnlock).toHaveBeenCalledTimes(1)
  })

  it('localizes a runtime superseded-session error', () => {
    const { manager } = retryManager()
    ;(
      manager as unknown as {
        handleEngineEvent: (event: { event: string; data: unknown }) => void
      }
    ).handleEngineEvent({
      event: 'error',
      data: { code: 'session_superseded', message: 'replaced' },
    })

    expect(manager.getStatus().last_error).toBe('该设备已在其他位置登录，会话已被替换')
  })
})

describe('EngineManager.enroll', () => {
  it('reuses the retained installation key', async () => {
    const retained: StoredIdentity = {
      deviceKey: 'device-key',
      peerId: 'old-peer',
      deviceName: 'test-device',
    }
    const save = vi.fn()
    const secure = {
      load: vi.fn(async () => retained),
      save,
      updateCredential: vi.fn(),
      clear: vi.fn(),
    } as unknown as SecureStore
    const settings = {
      load: () => ({ ...DEFAULT_SETTINGS }),
      save: vi.fn(),
    } as unknown as SettingsStore
    const manager = new EngineManager({
      userDataDir: '/tmp',
      appVersion: 'test',
      enginePath: '/nonexistent',
      settings,
      secure,
      getHelper: () => null,
    })
    vi.spyOn(manager, 'start').mockResolvedValue(undefined)
    const request = vi
      .spyOn(
        manager as unknown as {
          request: (method: string, params?: unknown, timeout?: number) => Promise<unknown>
        },
        'request',
      )
      .mockResolvedValue({
        status: {
          state: 'online',
          device_id: 9,
          user_id: 3,
          peer_id: 'peer-1',
          traffic_up: 0,
          traffic_down: 0,
        },
        device_key: 'device-key',
        credential: 'credential-2',
        center_public_key: 'center-key',
      })

    await manager.enroll({
      center: 'center-b',
      username: 'alice',
      password: 'secret',
      deviceName: 'office',
    })

    expect(request).toHaveBeenCalledWith(
      'enroll',
      expect.objectContaining({ center: 'center-b', device_key: 'device-key' }),
      60000,
    )
    expect(save).toHaveBeenCalledWith({
      center: 'center-b',
      deviceName: 'office',
      deviceKey: 'device-key',
      credential: 'credential-2',
      centerPublicKey: 'center-key',
      deviceId: 9,
      peerId: 'peer-1',
    })
    expect(manager.isSignedIn()).toBe(true)
  })
})
