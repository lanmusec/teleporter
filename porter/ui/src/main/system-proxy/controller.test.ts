import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { DEFAULT_SETTINGS } from '../../shared/defaults'
import type { AppSettings, EngineStatus, SystemProxyState } from '../../shared/types'
import { SettingsStore } from '../settings'
import {
  SystemProxyController,
  parseLoopbackIPv4,
  targetFromStatus,
} from './controller'
import type {
  HelperClientLike,
  HelperHello,
  HelperStatus,
  HelperTarget,
} from './helper-client'
import type { HelperInstallation, HelperInstallerLike } from './installer'

const onlineStatus: EngineStatus = {
  state: 'online',
  socks_addr: '127.0.0.1:1080',
  http_addr: '127.0.0.1:1081',
  traffic_up: 0,
  traffic_down: 0,
}

const offlineStatus: EngineStatus = {
  state: 'locked',
  traffic_up: 0,
  traffic_down: 0,
}

class FakeHelper implements HelperClientLike {
  statusState: HelperStatus = {
    version: 'test-helper',
    protocol_version: '1',
    platform: 'linux',
    state: 'disabled',
  }
  applied: HelperTarget[] = []
  restores = 0
  closed = false
  applyError: Error | null = null
  restoreStatus: HelperStatus | null = null
  private closeListener: (() => void) | null = null
  private eventListeners = new Set<(event: string, data: unknown) => void>()

  async connect(): Promise<HelperHello> {
    return { protocol_version: '1', version: 'test-helper', platform: 'linux', uid: 1000 }
  }

  async apply(target: HelperTarget): Promise<HelperStatus> {
    if (this.applyError) throw this.applyError
    this.applied.push(target)
    this.statusState = { ...this.statusState, state: 'active', target }
    return this.statusState
  }

  async restore(): Promise<HelperStatus> {
    this.restores++
    if (this.restoreStatus) return this.restoreStatus
    this.statusState = { ...this.statusState, state: 'disabled', target: undefined }
    return this.statusState
  }

  async status(): Promise<HelperStatus> {
    return this.statusState
  }

  close(): void {
    this.closed = true
  }

  onClose(listener: () => void): () => void {
    this.closeListener = listener
    return () => {
      if (this.closeListener === listener) this.closeListener = null
    }
  }

  onEvent(listener: (event: string, data: unknown) => void): () => void {
    this.eventListeners.add(listener)
    return () => this.eventListeners.delete(listener)
  }

  fireEvent(event: string): void {
    for (const listener of [...this.eventListeners]) listener(event, undefined)
  }

  fireClose(): void {
    this.closeListener?.()
  }
}

class FakeInstaller implements HelperInstallerLike {
  installation: HelperInstallation | null = { endpoint: '/tmp/helper.sock', token: 't'.repeat(64) }
  ensureCalls = 0
  uninstallCalls = 0
  ensureError: Error | null = null

  async connectInstalled(): Promise<HelperInstallation | null> {
    return this.installation
  }

  async ensureInstalled(): Promise<HelperInstallation> {
    this.ensureCalls++
    if (this.ensureError) throw this.ensureError
    if (!this.installation) throw new Error('install failed')
    return this.installation
  }

  async uninstall(): Promise<void> {
    this.uninstallCalls++
  }
}

interface Harness {
  controller: SystemProxyController
  settings: SettingsStore
  helper: FakeHelper
  installer: FakeInstaller
  states: SystemProxyState[]
  setEngine(status: EngineStatus): void
}

function makeHarness(initial: Partial<AppSettings> = {}): Harness {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-system-proxy-'))
  const settings = new SettingsStore(path.join(dir, 'settings.json'))
  settings.save({ ...DEFAULT_SETTINGS, ...initial })
  const helper = new FakeHelper()
  const installer = new FakeInstaller()
  let engine: EngineStatus = offlineStatus
  const states: SystemProxyState[] = []
  const controller = new SystemProxyController({
    settings,
    installer,
    createHelper: () => helper,
    getEngineStatus: () => engine,
    onState: (state) => states.push(state),
    appVersion: 'test',
    platform: 'darwin',
  })
  return {
    controller,
    settings,
    helper,
    installer,
    states,
    setEngine: (status) => {
      engine = status
    },
  }
}

describe('system proxy controller', () => {
  it('parses only IPv4 loopback listener addresses', () => {
    expect(parseLoopbackIPv4('127.0.0.1:1081')).toBe(1081)
    expect(parseLoopbackIPv4('[::1]:1081')).toBeNull()
    expect(parseLoopbackIPv4('127.0.0.1:0')).toBeNull()
    expect(parseLoopbackIPv4('localhost:1081')).toBeNull()
    expect(parseLoopbackIPv4(undefined)).toBeNull()
    expect(
      targetFromStatus({ ...onlineStatus, http_addr: '[::1]:1081' }),
    ).toBeNull()
    expect(targetFromStatus(onlineStatus)).toEqual({
      http_addr: '127.0.0.1:1081',
      socks_addr: '127.0.0.1:1080',
    })
  })

  it('stays disabled when the preference is off', async () => {
    const { controller } = makeHarness()
    const state = await controller.init()
    expect(state.phase).toBe('disabled')
    expect(state.desired).toBe(false)
  })

  it('restores leftover proxy state on startup even when the preference is off', async () => {
    const harness = makeHarness()
    harness.helper.statusState = {
      version: 'test-helper',
      protocol_version: '1',
      platform: 'darwin',
      state: 'active',
      target: { http_addr: '127.0.0.1:1081', socks_addr: '127.0.0.1:1080' },
    }
    const state = await harness.controller.init()
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.closed).toBe(true)
    expect(state.phase).toBe('disabled')
    expect(harness.installer.ensureCalls).toBe(0)
  })

  it('remembers the preference while offline and applies when online', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    const initial = await harness.controller.init()
    expect(initial.phase).toBe('pending')
    expect(harness.settings.load().systemProxyEnabled).toBe(true)
    expect(harness.installer.ensureCalls).toBe(0)

    harness.setEngine(onlineStatus)
    await harness.controller.syncEngine(onlineStatus)
    expect(harness.helper.applied).toHaveLength(1)
    expect(harness.helper.applied[0]).toEqual({
      http_addr: '127.0.0.1:1081',
      socks_addr: '127.0.0.1:1080',
    })
    const state = harness.controller.getState()
    expect(state.phase).toBe('active')
    expect(state.httpAddr).toBe('127.0.0.1:1081')
    expect(state.helperVersion).toBe('test-helper')
  })

  it('restores when the engine goes offline but keeps the preference', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    expect(harness.controller.getState().phase).toBe('active')

    const offline = { ...offlineStatus }
    harness.setEngine(offline)
    await harness.controller.syncEngine(offline)
    expect(harness.helper.restores).toBe(1)
    const state = harness.controller.getState()
    expect(state.phase).toBe('pending')
    expect(state.desired).toBe(true)
    expect(harness.settings.load().systemProxyEnabled).toBe(true)
  })

  it('restores and persists when the user turns it off', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    const state = await harness.controller.setDesired(false)
    expect(state.phase).toBe('disabled')
    expect(state.desired).toBe(false)
    expect(harness.helper.restores).toBe(1)
    expect(harness.settings.load().systemProxyEnabled).toBe(false)
  })

  it('rolls back the preference when installing the helper fails', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.installer.installation = null
    harness.installer.ensureError = new Error('user canceled')
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    expect(harness.controller.getState().phase).toBe('pending')

    await harness.controller.syncEngine({ ...onlineStatus, traffic_up: 1 })
    const state = harness.controller.getState()
    expect(state.phase).toBe('error')
    expect(state.desired).toBe(false)
    expect(state.message).toContain('user canceled')
    expect(harness.settings.load().systemProxyEnabled).toBe(false)
  })

  it('restores on lock/suspend and re-applies on resume', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    expect(harness.controller.getState().phase).toBe('active')

    const suspended = await harness.controller.suspend('screenLocked')
    expect(suspended.phase).toBe('pending')
    expect(harness.helper.restores).toBe(1)

    const resumed = await harness.controller.resume()
    expect(resumed.phase).toBe('active')
    expect(harness.helper.applied).toHaveLength(2)
  })

  it('handles GNOME screen lock events forwarded by the helper', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    expect(harness.controller.getState().phase).toBe('active')

    harness.helper.fireEvent('screen.lock')
    // 事件处理经串行队列执行；setDesired 会排在其后，用于等待锁屏恢复完成。
    await harness.controller.setDesired(true)
    expect(harness.helper.restores).toBe(1)
    expect(harness.controller.getState().phase).toBe('pending')

    harness.helper.fireEvent('screen.unlock')
    await harness.controller.setDesired(true)
    expect(harness.helper.applied).toHaveLength(2)
    expect(harness.controller.getState().phase).toBe('active')
  })

  it('reports conflicts instead of overwriting external changes', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.helper.statusState = {
      version: 'test-helper',
      protocol_version: '1',
      platform: 'darwin',
      state: 'active',
      target: { http_addr: '127.0.0.1:1081', socks_addr: '127.0.0.1:1080' },
    }
    harness.helper.restoreStatus = {
      version: 'test-helper',
      protocol_version: '1',
      platform: 'darwin',
      state: 'conflict',
      conflicts: ['Wi-Fi: Web Proxy changed by another program'],
    }
    const state = await harness.controller.init()
    expect(state.phase).toBe('conflict')
    expect(state.desired).toBe(true)
    expect(state.message).toContain('Web Proxy')
    expect(harness.helper.applied).toHaveLength(0)
  })

  it('re-renders the current message when the language changes', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine({ ...onlineStatus, http_addr: '[::1]:1081' })
    await harness.controller.init()
    expect(harness.controller.getState().message).toContain('IPv4')

    const emitted = harness.states.length
    harness.controller.setLanguage('en')
    const state = harness.controller.getState()
    expect(state.message).toContain('IPv4 loopback')
    expect(harness.states.length).toBe(emitted + 1)
  })

  it('rejects non-IPv4 loopback listeners when enabling', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    const ipv6 = { ...onlineStatus, http_addr: '[::1]:1081' }
    harness.setEngine(ipv6)
    await harness.controller.init()
    const state = harness.controller.getState()
    expect(state.phase).toBe('error')
    expect(state.message).toContain('IPv4')
    expect(harness.helper.applied).toHaveLength(0)
  })

  it('falls back to pending when the helper connection drops', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    expect(harness.controller.getState().phase).toBe('active')

    harness.helper.fireClose()
    const state = harness.controller.getState()
    expect(state.phase).toBe('pending')
    expect(state.message).toContain('断开')
    await harness.controller.setDesired(false)
  })

  it('restores and disconnects the helper on logout', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    expect(harness.controller.getState().phase).toBe('active')

    const state = await harness.controller.logout()
    expect(state.phase).toBe('disabled')
    expect(state.desired).toBe(false)
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.closed).toBe(true)
    expect(harness.settings.load().systemProxyEnabled).toBe(false)
    expect(harness.controller.getState().phase).toBe('disabled')
  })

  it('restores and uninstalls the helper', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    const state = await harness.controller.uninstall()
    expect(harness.helper.restores).toBe(1)
    expect(harness.installer.uninstallCalls).toBe(1)
    expect(state.phase).toBe('disabled')
    expect(state.desired).toBe(false)
    expect(harness.settings.load().systemProxyEnabled).toBe(false)
  })
})

describe('system proxy suppression for TUN mode', () => {
  it('restores the active proxy and never re-applies while suppressed', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.setEngine(onlineStatus)
    await harness.controller.init()
    expect(harness.controller.getState().phase).toBe('active')

    const suppressed = await harness.controller.setSuppressed(true)
    expect(suppressed.phase).toBe('suppressed')
    expect(suppressed.desired).toBe(true)
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.closed).toBe(true)

    const next = { ...onlineStatus, traffic_up: 7 }
    harness.setEngine(next)
    await harness.controller.syncEngine(next)
    expect(harness.controller.getState().phase).toBe('suppressed')
    expect(harness.helper.applied).toHaveLength(1)
    expect(harness.settings.load().systemProxyEnabled).toBe(true)

    const resumed = await harness.controller.setSuppressed(false)
    expect(resumed.phase).toBe('active')
    expect(harness.helper.applied).toHaveLength(2)
    expect(harness.settings.load().systemProxyEnabled).toBe(true)
  })

  it('restores leftover proxy state on startup without enabling it again', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.helper.statusState = {
      version: 'test-helper',
      protocol_version: '1',
      platform: 'darwin',
      state: 'active',
      target: { http_addr: '127.0.0.1:1081', socks_addr: '127.0.0.1:1080' },
    }
    await harness.controller.setSuppressed(true)
    const state = await harness.controller.init()
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.applied).toHaveLength(0)
    expect(harness.installer.ensureCalls).toBe(0)
    expect(state.phase).toBe('suppressed')
    expect(state.desired).toBe(true)
  })

  it('updates the preference while suppressed but applies it only after unsuppressing', async () => {
    const harness = makeHarness()
    harness.setEngine(onlineStatus)
    await harness.controller.setSuppressed(true)

    const state = await harness.controller.setDesired(true)
    expect(state.phase).toBe('suppressed')
    expect(state.desired).toBe(true)
    expect(harness.settings.load().systemProxyEnabled).toBe(true)
    expect(harness.helper.applied).toHaveLength(0)
    expect(harness.installer.ensureCalls).toBe(0)

    const resumed = await harness.controller.setSuppressed(false)
    expect(resumed.phase).toBe('active')
    expect(harness.helper.applied).toHaveLength(1)
  })
})
