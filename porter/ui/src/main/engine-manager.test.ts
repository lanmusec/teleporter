import { afterEach, describe, expect, it, vi } from 'vitest'
import { DEFAULT_SETTINGS } from '../shared/defaults'
import { translate } from '../shared/i18n'
import { autoUnlockDelayMs, EngineManager, helperBlocksConnect, unlockRetryable } from './engine-manager'
import { EngineRPCError } from './engine-rpc'
import type { SecureStore, StoredIdentity, LinkedIdentity } from './secure-store'
import type { SettingsStore } from './settings'
import { MAX_AUTO_RECONNECT_ATTEMPTS } from '../shared/types'
import type { EngineEvent, EngineStatus, HelperState, LogEntry } from '../shared/types'

const identity: StoredIdentity = {
  center: '/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWTest',
  deviceName: 'test-device',
  deviceKey: 'device-key',
  credential: 'credential',
  centerPublicKey: 'center-public-key',
}

const onlineStatus: EngineStatus = { state: 'online', traffic_up: 0, traffic_down: 0 }

function retryManager(getHelperState?: () => HelperState): {
  manager: EngineManager
} {
  const secure = {
    load: async () => identity,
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
    getHelperState,
  })
  // requestUnlock is mocked in these tests; mark the control channel usable so
  // retryAutoUnlock reaches it.
  ;(manager as unknown as { rpc: unknown }).rpc = { connected: true }
  return { manager }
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

describe('EngineManager.logs', () => {
  it('streams app-level logs to the renderer', () => {
    const { manager } = retryManager()
    const events: EngineEvent[] = []
    manager.onEvent = (event) => events.push(event)

    manager.addAppLog('warn', 'connection failed: probe')

    const entry = events.find((event) => event.event === 'log')?.data as LogEntry | undefined
    expect(entry).toMatchObject({
      source: 'app',
      level: 'warn',
      message: 'connection failed: probe',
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
    expect(unlockRetryable(new EngineRPCError('helper_unavailable', 'net-helper is not ready'))).toBe(false)
  })

  it('recovers from a transient startup failure', async () => {
    vi.useFakeTimers()
    const { manager } = retryManager()
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockRejectedValueOnce(new EngineRPCError('center_unreachable', 'stream negotiation timed out'))
      .mockResolvedValueOnce({ status: onlineStatus, credential: 'refreshed-credential' })

    await (manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> })
      .unlockWithIdentity(identity)
    expect(manager.getStatus().state).toBe('error')
    expect(manager.getStatus().last_error).toBe(translate(DEFAULT_SETTINGS.language, 'error.network'))
    expect(manager.getReconnect()).toMatchObject({ phase: 'retrying', attempt: 1 })
    expect(manager.getLogs().some((entry) => entry.message.includes('stream negotiation timed out'))).toBe(
      true,
    )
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
    expect(manager.getReconnect().phase).toBe('idle')
    const stored = (manager as unknown as { storedIdentity: StoredIdentity | null }).storedIdentity
    expect(stored?.credential).toBe('refreshed-credential')
    expect(
      manager.getLogs().some((entry) => entry.message.includes('automatic reconnect succeeded')),
    ).toBe(true)
  })

  it('reports one localized reason instead of the raw unlock error', async () => {
    vi.useFakeTimers()
    const { manager } = retryManager()
    const errors: EngineEvent[] = []
    manager.onEvent = (event) => {
      if (event.event === 'error') errors.push(event)
    }
    const raw = 'stream negotiation timed out'
    const err = new EngineRPCError('center_unreachable', raw)
    let rejectUnlock!: (error: unknown) => void
    const pending = new Promise<never>((_, reject) => {
      rejectUnlock = reject
    })
    vi.spyOn(
      manager as unknown as { requestUnlock: () => Promise<unknown> },
      'requestUnlock',
    ).mockReturnValue(pending)
    // The real requestUnlock sets this before the engine error event arrives.
    ;(manager as unknown as { unlockInFlight: Promise<unknown> }).unlockInFlight = pending

    const run = (
      manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> }
    ).unlockWithIdentity(identity)
    ;(
      manager as unknown as {
        handleEngineEvent: (event: { event: string; data: unknown }) => void
      }
    ).handleEngineEvent({ event: 'error', data: { message: raw } })
    rejectUnlock(err)
    await run

    const reason = translate(DEFAULT_SETTINGS.language, 'error.network')
    expect(errors).toHaveLength(1)
    expect(errors[0].data).toMatchObject({ code: 'center_unreachable', message: reason })
    expect(JSON.stringify(errors)).not.toContain(raw)
    expect(manager.getStatus().last_error).toBe(reason)
    expect(manager.getLogs().some((entry) => entry.message.includes(raw))).toBe(true)
  })

  it('maps helper failures to an actionable reason', () => {
    const { manager } = retryManager()
    const raw =
      'engine: dial net-helper: dial unix /tmp/tporter-nethelper-1000/control.sock: connect: connection refused'
    ;(
      manager as unknown as {
        handleEngineEvent: (event: { event: string; data: unknown }) => void
      }
    ).handleEngineEvent({
      event: 'error',
      data: { code: 'session_failed', message: raw },
    })

    const reason = translate(DEFAULT_SETTINGS.language, 'error.helperUnavailable')
    expect(manager.getStatus().last_error).toBe(reason)
    expect(manager.getReconnect()).toMatchObject({ phase: 'failed', reason })
    expect(JSON.stringify(manager.getReconnect())).not.toContain('net-helper')
    expect(manager.getLogs().some((entry) => entry.message.includes('net-helper'))).toBe(true)
  })

  it('maps runtime engine errors to a reason and logs the raw detail', () => {
    const { manager } = retryManager()
    const errors: EngineEvent[] = []
    manager.onEvent = (event) => {
      if (event.event === 'error') errors.push(event)
    }
    const raw = 'rpc: device revoked (serial 9f3)'
    const events = manager as unknown as {
      handleEngineEvent: (event: { event: string; data: unknown }) => void
    }

    events.handleEngineEvent({ event: 'status.changed', data: { state: 'unauthorized', last_error: raw } })
    expect(manager.getStatus().last_error).not.toContain('serial 9f3')
    events.handleEngineEvent({
      event: 'error',
      data: { code: 'device_revoked', message: raw },
    })

    const reason = translate(DEFAULT_SETTINGS.language, 'error.deviceRevoked')
    expect(manager.getStatus().last_error).toBe(reason)
    expect(errors).toHaveLength(1)
    expect(errors[0].data).toMatchObject({ code: 'device_revoked', message: reason })
    expect(JSON.stringify(errors)).not.toContain('serial 9f3')
    expect(manager.getLogs().some((entry) => entry.message.includes('serial 9f3'))).toBe(true)
  })

  it('enters the retry cycle for a transient runtime error', async () => {
    vi.useFakeTimers()
    const { manager } = retryManager()
    await manager.init()

    ;(
      manager as unknown as {
        handleEngineEvent: (event: { event: string; data: unknown }) => void
      }
    ).handleEngineEvent({
      event: 'error',
      data: { message: 'overlay session ended unexpectedly' },
    })

    expect(manager.getReconnect()).toMatchObject({ phase: 'retrying', attempt: 1 })
    expect(manager.getReconnect().nextRetryAt).toBeDefined()
  })

  it('stops after the automatic retry budget', async () => {
    vi.useFakeTimers()
    const { manager } = retryManager()
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockRejectedValue(new EngineRPCError('center_unreachable', 'timeout'))

    await (
      manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> }
    ).unlockWithIdentity(identity)
    expect(manager.getReconnect()).toMatchObject({ phase: 'retrying', attempt: 1 })

    for (let i = 0; i < MAX_AUTO_RECONNECT_ATTEMPTS; i++) {
      await vi.advanceTimersByTimeAsync(30_000)
    }

    expect(requestUnlock).toHaveBeenCalledTimes(1 + MAX_AUTO_RECONNECT_ATTEMPTS)
    expect(manager.getReconnect()).toMatchObject({
      phase: 'failed',
      attempt: MAX_AUTO_RECONNECT_ATTEMPTS,
      reason: translate(DEFAULT_SETTINGS.language, 'error.network'),
    })
    expect(manager.getReconnect().nextRetryAt).toBeUndefined()

    await vi.advanceTimersByTimeAsync(120_000)
    expect(requestUnlock).toHaveBeenCalledTimes(1 + MAX_AUTO_RECONNECT_ATTEMPTS)
    expect(manager.getReconnect().phase).toBe('failed')
  })

  it('cancels a pending retry and stops future attempts', async () => {
    vi.useFakeTimers()
    const { manager } = retryManager()
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockRejectedValue(new EngineRPCError('center_unreachable', 'timeout'))
    vi.spyOn(manager, 'stop').mockResolvedValue(undefined)

    await (
      manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> }
    ).unlockWithIdentity(identity)
    expect(manager.getReconnect().phase).toBe('retrying')

    await manager.cancel()

    expect(manager.getReconnect().phase).toBe('idle')
    expect(manager.getStatus().state).toBe('locked')
    await vi.advanceTimersByTimeAsync(120_000)
    expect(requestUnlock).toHaveBeenCalledTimes(1)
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

  it('enters the reconnect flow when enrollment cannot establish the overlay', async () => {
    vi.useFakeTimers()
    try {
      const retained: StoredIdentity = {
        deviceKey: 'device-key',
        peerId: 'old-peer',
        deviceName: 'test-device',
      }
      const save = vi.fn(async () => undefined)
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
      const raw = 'engine: route 10.241.0.0/24 has no relay-only gateway candidate'
      vi.spyOn(
        manager as unknown as {
          request: (method: string, params?: unknown, timeout?: number) => Promise<unknown>
        },
        'request',
      ).mockResolvedValue({
        status: {
          state: 'error',
          last_error: raw,
          traffic_up: 0,
          traffic_down: 0,
        },
        device_key: 'device-key',
        credential: 'credential-2',
        center_public_key: 'center-key',
      })

      const status = await manager.enroll({
        center: 'center-b',
        username: 'alice',
        password: 'secret',
        deviceName: 'office',
      })

      const reason = translate(DEFAULT_SETTINGS.language, 'error.gatewayUnavailable')
      expect(status.state).toBe('error')
      expect(status.last_error).toBe(reason)
      expect(manager.getReconnect()).toMatchObject({
        phase: 'retrying',
        attempt: 1,
        reason,
        initial: true,
      })
      expect(save).toHaveBeenCalled()
      expect(JSON.stringify(manager.getStatus())).not.toContain('relay-only gateway candidate')
      expect(JSON.stringify(manager.getReconnect())).not.toContain('relay-only gateway candidate')
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('helper gating', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('identifies the helper phases that must block a connection', () => {
    expect(['not_installed', 'starting', 'error'].map((phase) => helperBlocksConnect({ phase } as HelperState))).toEqual([
      true,
      true,
      true,
    ])
    expect(['ready', 'unsupported'].map((phase) => helperBlocksConnect({ phase } as HelperState))).toEqual([
      false,
      false,
    ])
  })

  it('blocks connection attempts while the helper is not usable', async () => {
    const { manager } = retryManager(() => ({ phase: 'not_installed', message: 'net-helper binary not found' }))
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockResolvedValue({ status: onlineStatus, credential: 'credential' })

    await (manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> })
      .unlockWithIdentity(identity)

    const reason = translate(DEFAULT_SETTINGS.language, 'error.helperUnavailable')
    expect(requestUnlock).not.toHaveBeenCalled()
    expect(manager.getReconnect()).toMatchObject({ phase: 'failed', reason })
    expect(manager.getStatus().last_error).toBe(reason)
    expect(
      manager.getLogs().some((entry) => entry.message.includes('unlock failed (helper_unavailable)')),
    ).toBe(true)
  })

  it('allows connection attempts when the helper is intentionally unsupported', async () => {
    const { manager } = retryManager(() => ({ phase: 'unsupported' }))
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockResolvedValue({ status: onlineStatus, credential: 'credential' })

    await (manager as unknown as { unlockWithIdentity: (id: StoredIdentity) => Promise<void> })
      .unlockWithIdentity(identity)

    expect(requestUnlock).toHaveBeenCalledTimes(1)
    expect(manager.getStatus().state).toBe('online')
  })

  it('does not start automatic retries while the helper is unavailable', async () => {
    const { manager } = retryManager(() => ({ phase: 'error', message: 'net-helper did not start' }))
    await manager.init()
    const requestUnlock = vi
      .spyOn(manager as unknown as { requestUnlock: () => Promise<unknown> }, 'requestUnlock')
      .mockResolvedValue({ status: onlineStatus, credential: 'credential' })

    await (manager as unknown as { retryAutoUnlock: () => Promise<void> }).retryAutoUnlock()

    const reason = translate(DEFAULT_SETTINGS.language, 'error.helperUnavailable')
    expect(requestUnlock).not.toHaveBeenCalled()
    expect(manager.getReconnect()).toMatchObject({ phase: 'failed', reason })
  })

  it('maps the engine helper_unavailable code to a localized reason', () => {
    const { manager } = retryManager()
    ;(
      manager as unknown as {
        handleEngineEvent: (event: { event: string; data: unknown }) => void
      }
    ).handleEngineEvent({
      event: 'error',
      data: { code: 'helper_unavailable', message: 'net-helper is not ready' },
    })

    const reason = translate(DEFAULT_SETTINGS.language, 'error.helperUnavailable')
    expect(manager.getStatus().last_error).toBe(reason)
    expect(manager.getReconnect()).toMatchObject({ phase: 'failed', reason })
  })
})

describe('startup login requirement', () => {
  function startupManager(save: ReturnType<typeof vi.fn>): EngineManager {
    const secure = {
      load: async () => ({ ...identity, centerPublicKey: 'center-public-key' }),
      save,
      updateCredential: vi.fn(),
      clear: vi.fn(),
    } as unknown as SecureStore
    const settings = {
      load: () => ({ ...DEFAULT_SETTINGS, center: identity.center }),
      save: vi.fn(),
    } as unknown as SettingsStore
    return new EngineManager({
      userDataDir: '/tmp',
      appVersion: 'test',
      enginePath: '/nonexistent',
      settings,
      secure,
      getHelper: () => null,
    })
  }

  it('discards the stored session credential and keeps the installation identity', async () => {
    const save = vi.fn().mockResolvedValue(undefined)
    const manager = startupManager(save)
    await manager.init()
    expect(manager.isSignedIn()).toBe(true)

    await manager.requireLoginOnStartup()

    expect(manager.isSignedIn()).toBe(false)
    expect(manager.identity()).toMatchObject({ deviceName: 'test-device', loggedIn: false })
    expect(save).toHaveBeenCalledWith({ deviceKey: 'device-key', deviceName: 'test-device' })
    expect(manager.getLogs().some((entry) => entry.message.includes('startup requires sign-in'))).toBe(true)
  })

  it('still requires sign-in when discarding the credential fails', async () => {
    const save = vi.fn().mockRejectedValue(new Error('disk full'))
    const manager = startupManager(save)
    await manager.init()

    await manager.requireLoginOnStartup()

    expect(manager.isSignedIn()).toBe(false)
    expect(manager.getLogs().some((entry) => entry.message.includes('failed to discard'))).toBe(true)
  })

  it('does not auto-unlock on startup even if a credential is still on disk', async () => {
    const save = vi.fn().mockRejectedValue(new Error('disk full'))
    const manager = startupManager(save)
    await manager.init()
    await manager.requireLoginOnStartup()
    const internals = manager as unknown as {
      spawnEngine: () => void
      connectRPC: () => Promise<void>
      hello: () => Promise<void>
      request: () => Promise<EngineStatus>
      unlockWithIdentity: (id: StoredIdentity) => Promise<void>
      doStart: () => Promise<void>
    }
    const unlock = vi.spyOn(internals, 'unlockWithIdentity').mockResolvedValue(undefined)
    internals.spawnEngine = vi.fn()
    internals.connectRPC = vi.fn().mockResolvedValue(undefined)
    internals.hello = vi.fn().mockResolvedValue(undefined)
    internals.request = vi.fn().mockResolvedValue({ state: 'locked', traffic_up: 0, traffic_down: 0 })

    await internals.doStart()

    expect(unlock).not.toHaveBeenCalled()
    expect(manager.isSignedIn()).toBe(false)
  })

  it('auto-unlocks an in-session engine restart from the in-memory credential', async () => {
    const save = vi.fn().mockResolvedValue(undefined)
    const manager = startupManager(save)
    await manager.init()
    await manager.requireLoginOnStartup()
    const internals = manager as unknown as {
      spawnEngine: () => void
      connectRPC: () => Promise<void>
      hello: () => Promise<void>
      request: () => Promise<EngineStatus>
      requestUnlock: () => Promise<{ status: EngineStatus; credential: string }>
      applyUnlock: (id: LinkedIdentity) => Promise<unknown>
      unlockWithIdentity: (id: StoredIdentity) => Promise<void>
      doStart: () => Promise<void>
    }
    vi.spyOn(internals, 'requestUnlock').mockResolvedValue({
      status: onlineStatus,
      credential: 'fresh-credential',
    })
    await internals.applyUnlock({
      ...identity,
      center: identity.center as string,
      credential: identity.credential as string,
      centerPublicKey: 'center-public-key',
    })
    const unlock = vi.spyOn(internals, 'unlockWithIdentity').mockResolvedValue(undefined)
    internals.spawnEngine = vi.fn()
    internals.connectRPC = vi.fn().mockResolvedValue(undefined)
    internals.hello = vi.fn().mockResolvedValue(undefined)
    internals.request = vi.fn().mockResolvedValue({ state: 'locked', traffic_up: 0, traffic_down: 0 })

    await internals.doStart()

    expect(unlock).toHaveBeenCalledTimes(1)
  })
})
