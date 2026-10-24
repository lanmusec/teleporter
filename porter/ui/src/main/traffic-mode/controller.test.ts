import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { DEFAULT_SETTINGS } from '../../shared/defaults'
import type { Language } from '../../shared/i18n'
import type {
  AppSettings,
  EngineStatus,
  SystemProxyState,
  TrafficModeState,
  TunState,
} from '../../shared/types'
import { SettingsStore } from '../settings'
import { TrafficModeController, type TrafficModeSystemProxy } from './controller'
import type { TrafficModeTun } from './controller'

const engineStatus: EngineStatus = { state: 'stopped', traffic_up: 0, traffic_down: 0 }

class FakeProxy implements TrafficModeSystemProxy {
  suppressed = false
  desired = false
  suppressPhase: SystemProxyState['phase'] | null = null
  suppressMessage: string | undefined
  log: string[]

  constructor(log: string[]) {
    this.log = log
  }

  async setSuppressed(suppressed: boolean): Promise<SystemProxyState> {
    this.suppressed = suppressed
    this.log.push(`proxy.suppress:${suppressed}`)
    if (suppressed && this.suppressPhase) {
      return { desired: this.desired, phase: this.suppressPhase, message: this.suppressMessage }
    }
    return this.getState()
  }

  async setDesired(enabled: boolean): Promise<SystemProxyState> {
    this.desired = enabled
    this.log.push(`proxy.desired:${enabled}`)
    return this.getState()
  }

  getState(): SystemProxyState {
    return {
      desired: this.desired,
      phase: this.suppressed ? 'suppressed' : this.desired ? 'active' : 'disabled',
    }
  }
}

class FakeTun implements TrafficModeTun {
  state: TunState = { desired: false, phase: 'disabled' }
  initCalls: boolean[] = []
  enableCalls = 0
  disableCalls = 0
  uninstallCalls = 0
  logoutCalls = 0
  syncCalls = 0
  applySettingsCalls = 0
  languages: Language[] = []
  enableResult: Partial<TunState> = { phase: 'active' }
  disableResult: Partial<TunState> = { phase: 'disabled' }
  log: string[]

  constructor(log: string[]) {
    this.log = log
  }

  async init(desired: boolean): Promise<TunState> {
    this.initCalls.push(desired)
    this.log.push(`tun.init:${desired}`)
    this.state = {
      desired,
      phase: desired ? 'pending' : 'disabled',
    }
    return this.getState()
  }

  async enable(): Promise<TunState> {
    this.enableCalls++
    this.log.push('tun.enable')
    this.state = { desired: true, phase: 'active', ...this.enableResult }
    return this.getState()
  }

  async disable(): Promise<TunState> {
    this.disableCalls++
    this.log.push('tun.disable')
    this.state = { desired: false, phase: 'disabled', ...this.disableResult }
    return this.getState()
  }

  async uninstall(): Promise<TunState> {
    this.uninstallCalls++
    this.state = { desired: false, phase: 'disabled' }
    return this.getState()
  }

  async suspend(): Promise<TunState> {
    this.state = { ...this.state, phase: 'suspended' }
    return this.getState()
  }

  async resume(): Promise<TunState> {
    return this.getState()
  }

  async logout(): Promise<TunState> {
    this.logoutCalls++
    this.state = { desired: true, phase: 'pending' }
    return this.getState()
  }

  async prepareForQuit(): Promise<void> {
    this.log.push('tun.prepareForQuit')
  }

  async syncEngine(): Promise<void> {
    this.syncCalls++
  }

  async applySettings(): Promise<void> {
    this.applySettingsCalls++
  }

  setLanguage(language: Language): void {
    this.languages.push(language)
  }

  getState(): TunState {
    return { ...this.state }
  }
}

interface Harness {
  controller: TrafficModeController
  settings: SettingsStore
  proxy: FakeProxy
  tun: FakeTun
  log: string[]
  states: TrafficModeState[]
}

function makeHarness(initial: Partial<AppSettings> = {}): Harness {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-traffic-mode-'))
  const settings = new SettingsStore(path.join(dir, 'settings.json'))
  settings.save({ ...DEFAULT_SETTINGS, ...initial })
  const log: string[] = []
  const proxy = new FakeProxy(log)
  const tun = new FakeTun(log)
  const states: TrafficModeState[] = []
  const controller = new TrafficModeController({
    settings,
    systemProxy: proxy,
    tun,
    getEngineStatus: () => engineStatus,
    onState: (state) => states.push(state),
    getLanguage: () => 'zh-CN',
  })
  return { controller, settings, proxy, tun, log, states }
}

describe('traffic mode controller', () => {
  it('suppresses the system proxy before starting a persisted TUN mode', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    const state = await harness.controller.init()
    expect(state.mode).toBe('tun')
    expect(harness.log.slice(0, 2)).toEqual(['proxy.suppress:true', 'tun.init:true'])
    expect(harness.proxy.suppressed).toBe(true)
  })

  it('starts in proxy mode without touching the TUN helper', async () => {
    const harness = makeHarness()
    const state = await harness.controller.init()
    expect(state.mode).toBe('proxy')
    expect(harness.log.slice(0, 2)).toEqual(['proxy.suppress:false', 'tun.init:false'])
    expect(harness.tun.enableCalls).toBe(0)
  })

  it('persists the TUN intent and suppresses the proxy before enabling capture', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    const state = await harness.controller.setMode('tun')
    expect(state.mode).toBe('tun')
    expect(state.switching).toBe(false)
    expect(harness.settings.load().trafficMode).toBe('tun')
    expect(harness.settings.load().systemProxyEnabled).toBe(true)
    expect(harness.log).toEqual(['proxy.suppress:true', 'tun.enable'])
    expect(harness.proxy.suppressed).toBe(true)
    expect(harness.tun.enableCalls).toBe(1)
  })

  it('postpones TUN while the system proxy cannot be restored', async () => {
    const harness = makeHarness({ systemProxyEnabled: true })
    harness.proxy.suppressPhase = 'conflict'
    harness.proxy.suppressMessage = 'proxy settings changed externally'
    const state = await harness.controller.setMode('tun')
    expect(state.mode).toBe('tun')
    expect(state.message).toContain('proxy settings changed externally')
    expect(harness.settings.load().trafficMode).toBe('tun')
    expect(harness.tun.enableCalls).toBe(0)
  })

  it('keeps TUN mode when activation fails and reports the pending reason', async () => {
    const harness = makeHarness()
    harness.tun.enableResult = { phase: 'error', message: 'install cancelled' }
    const state = await harness.controller.setMode('tun')
    expect(state.mode).toBe('tun')
    expect(state.message).toContain('install cancelled')
    expect(harness.settings.load().trafficMode).toBe('tun')
    expect(harness.proxy.suppressed).toBe(true)
  })

  it('treats selecting TUN again as an explicit retry', async () => {
    const harness = makeHarness()
    harness.tun.enableResult = { phase: 'error', message: 'install cancelled' }
    await harness.controller.setMode('tun')
    expect(harness.tun.enableCalls).toBe(1)

    harness.tun.enableResult = { phase: 'active' }
    const state = await harness.controller.setMode('tun')
    expect(state.mode).toBe('tun')
    expect(state.message).toBeUndefined()
    expect(harness.tun.enableCalls).toBe(2)
    expect(harness.states.some((entry) => entry.switching)).toBe(true)
    expect(harness.states[harness.states.length - 1].switching).toBe(false)
  })

  it('returns to proxy mode only after TUN was fully restored', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    await harness.controller.init()
    const state = await harness.controller.setMode('proxy')
    expect(state.mode).toBe('proxy')
    expect(harness.settings.load().trafficMode).toBe('proxy')
    expect(harness.tun.disableCalls).toBe(1)
    expect(harness.log).toContain('tun.disable')
    expect(harness.proxy.suppressed).toBe(false)
  })

  it('keeps TUN and suppression when restore conflicts', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    await harness.controller.init()
    harness.tun.disableResult = { phase: 'conflict', message: 'route changed externally' }
    const state = await harness.controller.setMode('proxy')
    expect(state.mode).toBe('tun')
    expect(state.message).toContain('route changed externally')
    expect(harness.settings.load().trafficMode).toBe('tun')
    expect(harness.proxy.suppressed).toBe(true)
  })

  it('allows leaving TUN mode on unsupported platforms where no capture exists', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.tun.disableResult = { phase: 'unsupported' }
    const state = await harness.controller.setMode('proxy')
    expect(state.mode).toBe('proxy')
    expect(harness.settings.load().trafficMode).toBe('proxy')
    expect(harness.proxy.suppressed).toBe(false)
  })

  it('rejects system proxy changes in TUN mode without touching the preference', async () => {
    const harness = makeHarness({ trafficMode: 'tun', systemProxyEnabled: false })
    await harness.controller.init()
    await expect(harness.controller.setSystemProxy(true)).rejects.toThrow(
      'TUN 模式下不能开启系统代理',
    )
    expect(harness.proxy.log).not.toContain('proxy.desired:true')
    expect(harness.settings.load().systemProxyEnabled).toBe(false)
  })

  it('delegates system proxy changes in proxy mode', async () => {
    const harness = makeHarness()
    await harness.controller.init()
    const state = await harness.controller.setSystemProxy(true)
    expect(state.desired).toBe(true)
    expect(harness.proxy.log).toContain('proxy.desired:true')
    expect(harness.proxy.desired).toBe(true)
  })

  it('uninstalls the helper only after switching back to proxy', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    await harness.controller.init()
    await harness.controller.uninstallTunHelper()
    expect(harness.tun.disableCalls).toBe(1)
    expect(harness.tun.uninstallCalls).toBe(1)
    expect(harness.controller.getState().mode).toBe('proxy')
    expect(harness.settings.load().trafficMode).toBe('proxy')
  })

  it('refuses to uninstall while the capture cannot be restored', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    await harness.controller.init()
    harness.tun.disableResult = { phase: 'conflict', message: 'dns changed externally' }
    await harness.controller.uninstallTunHelper()
    expect(harness.tun.uninstallCalls).toBe(0)
    expect(harness.controller.getState().mode).toBe('tun')
  })

  it('keeps the mode on logout and delegates engine synchronization', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    await harness.controller.init()
    await harness.controller.logout()
    await harness.controller.syncEngine(engineStatus)
    await harness.controller.applySettings()
    expect(harness.tun.logoutCalls).toBe(1)
    expect(harness.tun.syncCalls).toBe(1)
    expect(harness.tun.applySettingsCalls).toBe(1)
    expect(harness.settings.load().trafficMode).toBe('tun')
  })

  it('propagates language changes to the TUN controller', () => {
    const harness = makeHarness()
    harness.controller.setLanguage('en')
    expect(harness.tun.languages).toEqual(['en'])
  })

  it('runs startup suppression and TUN initialization as separate steps', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    await harness.controller.prepare()
    expect(harness.proxy.suppressed).toBe(true)
    expect(harness.tun.initCalls).toEqual([])
    await harness.controller.start()
    expect(harness.tun.initCalls).toEqual([true])
  })
})
