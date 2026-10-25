import { beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  expose: vi.fn(),
  invoke: vi.fn(),
  on: vi.fn(),
  removeListener: vi.fn(),
}))

vi.mock('electron', () => ({
  contextBridge: { exposeInMainWorld: mocks.expose },
  ipcRenderer: {
    invoke: mocks.invoke,
    on: mocks.on,
    removeListener: mocks.removeListener,
  },
}))

describe('preload bridge', () => {
  beforeEach(() => {
    mocks.expose.mockClear()
    mocks.invoke.mockReset()
    mocks.on.mockReset()
    mocks.removeListener.mockReset()
  })

  it('exposes the overlay control API', async () => {
    await import('./preload')
    expect(mocks.expose).toHaveBeenCalledTimes(1)
    const [name, api] = mocks.expose.mock.calls[0] as [string, Record<string, unknown>]
    expect(name).toBe('teleporter')
    for (const method of [
      'init',
      'enroll',
      'unlock',
      'lock',
      'refresh',
      'logout',
      'getLogs',
      'updateSettings',
      'repairHelper',
      'quit',
      'copyText',
      'onEvent',
    ]) {
      expect(typeof api[method]).toBe('function')
    }
    mocks.invoke.mockResolvedValue({ state: 'locked' })
    await (api.init as () => Promise<unknown>)()
    expect(mocks.invoke).toHaveBeenCalledWith('app:init')
    await (api.repairHelper as () => Promise<unknown>)()
    expect(mocks.invoke).toHaveBeenCalledWith('app:repair-helper')
    const unsubscribe = (api.onEvent as (cb: (e: unknown) => void) => () => void)(() => undefined)
    expect(mocks.on).toHaveBeenCalledWith('engine:event', expect.any(Function))
    unsubscribe()
    expect(mocks.removeListener).toHaveBeenCalledWith('engine:event', expect.any(Function))
  })
})
