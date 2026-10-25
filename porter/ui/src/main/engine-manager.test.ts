import { describe, expect, it, vi } from 'vitest'
import { DEFAULT_SETTINGS } from '../shared/defaults'
import { EngineManager } from './engine-manager'
import type { SecureStore } from './secure-store'
import type { SettingsStore } from './settings'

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
