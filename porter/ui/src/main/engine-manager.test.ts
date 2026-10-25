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
    load: () => identity,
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

describe('EngineManager.logout', () => {
  it('stops the engine before clearing the local identity', async () => {
    const clear = vi.fn()
    const secure = {
      load: vi.fn(() => null),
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
    expect(clear).toHaveBeenCalledTimes(1)
    expect(stop.mock.invocationCallOrder[0]).toBeLessThan(clear.mock.invocationCallOrder[0])
    expect(manager.getStatus()).toEqual({ state: 'stopped', traffic_up: 0, traffic_down: 0 })
    expect(manager.getLogs().map((entry) => entry.message)).toContain('local device identity cleared')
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
})
