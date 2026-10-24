import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { DEFAULT_SETTINGS } from '../../shared/defaults'
import { TUN_FIXED } from '../../shared/tun'
import type { AppSettings, EngineStatus } from '../../shared/types'
import { SettingsStore } from '../settings'
import { TunController } from './controller'
import {
  TunHelperClientError,
  type TunApplyConfig,
  type TunHelperClientLike,
  type TunHelperHello,
  type TunHelperStatus,
} from './helper-client'
import {
  TunInstallerError,
  type TunHelperInstallation,
  type TunInstallOptions,
  type TunInstallerLike,
} from './installer'

const onlineStatus: EngineStatus = {
  state: 'online',
  socks_addr: '127.0.0.1:1080',
  http_addr: '127.0.0.1:1081',
  traffic_up: 0,
  traffic_down: 0,
  gateways: [
    {
      peer_id: 'peer-a',
      network_uid: 1,
      egress_cidrs: ['10.10.0.0/24', '10.10.1.0/24'],
    },
  ],
}

const offlineStatus: EngineStatus = {
  state: 'locked',
  traffic_up: 0,
  traffic_down: 0,
}

function helperStatus(overrides: Partial<TunHelperStatus> = {}): TunHelperStatus {
  return {
    version: 'tun-helper-1',
    protocol_version: '1',
    platform: 'darwin',
    state: 'disabled',
    fake_ip_cidr: TUN_FIXED.fakeIpCidr,
    tun_address: TUN_FIXED.tunAddress,
    dns_addr: TUN_FIXED.dnsAddr,
    mtu: TUN_FIXED.mtu,
    ...overrides,
  }
}

class FakeTunHelper implements TunHelperClientLike {
  statusState = helperStatus()
  applied: TunApplyConfig[] = []
  applyFailures: Error[] = []
  connectFailures: Error[] = []
  restores = 0
  restoreStatus: TunHelperStatus | null = null
  restoreError: Error | null = null
  closed = false
  connectCalls = 0
  private closeListener: (() => void) | null = null
  private eventListeners = new Set<(event: string, data: unknown) => void>()

  async connect(
    _endpoint: string,
    _token: string,
    _appVersion: string,
  ): Promise<TunHelperHello> {
    this.connectCalls++
    const failure = this.connectFailures.shift()
    if (failure) throw failure
    this.closed = false
    return {
      protocol_version: '1',
      version: 'tun-helper-1',
      platform: 'darwin',
      fake_ip_cidr: TUN_FIXED.fakeIpCidr,
      tun_address: TUN_FIXED.tunAddress,
      dns_addr: TUN_FIXED.dnsAddr,
      mtu: TUN_FIXED.mtu,
    }
  }

  async apply(config: TunApplyConfig): Promise<TunHelperStatus> {
    const failure = this.applyFailures.shift()
    if (failure) throw failure
    this.applied.push(config)
    this.statusState = helperStatus({
      state: 'active',
      interface: 'utun7',
      config,
      warnings: [{ code: 'helperWarning', detail: 'from-helper' }],
    })
    return this.statusState
  }

  async restore(): Promise<TunHelperStatus> {
    this.restores++
    if (this.restoreError) throw this.restoreError
    if (this.restoreStatus) return this.restoreStatus
    this.statusState = helperStatus()
    return this.statusState
  }

  async status(): Promise<TunHelperStatus> {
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

  fireClose(): void {
    this.closeListener?.()
  }
}

class FakeInstaller implements TunInstallerLike {
  installation: TunHelperInstallation | null = {
    endpoint: '/tmp/tporter-net-helper.sock',
    token: 't'.repeat(64),
  }
  ensureCalls = 0
  ensureOptions: Array<TunInstallOptions | undefined> = []
  uninstallCalls = 0
  ensureError: Error | null = null

  async connectInstalled(): Promise<TunHelperInstallation | null> {
    return this.installation
  }

  async isInstalled(): Promise<boolean> {
    return this.installation !== null
  }

  async ensureInstalled(options?: TunInstallOptions): Promise<TunHelperInstallation> {
    this.ensureCalls++
    this.ensureOptions.push(options)
    if (this.ensureError) throw this.ensureError
    if (!this.installation) {
      this.installation = { endpoint: '/tmp/tporter-net-helper.sock', token: 't'.repeat(64) }
    }
    return this.installation
  }

  async uninstall(): Promise<void> {
    this.uninstallCalls++
    this.installation = null
  }
}

interface Harness {
  controller: TunController
  settings: SettingsStore
  helper: FakeTunHelper
  installer: FakeInstaller
  states: Array<{ phase: string; desired: boolean }>
  setEngine(status: EngineStatus): void
  setSignature(signature: string): void
}

function makeHarness(initial: Partial<AppSettings> = {}): Harness {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-tun-'))
  const settings = new SettingsStore(path.join(dir, 'settings.json'))
  settings.save({ ...DEFAULT_SETTINGS, ...initial })
  const helper = new FakeTunHelper()
  const installer = new FakeInstaller()
  let engine: EngineStatus = offlineStatus
  let signature = 'net-a'
  const states: Array<{ phase: string; desired: boolean }> = []
  const controller = new TunController({
    settings,
    installer,
    createHelper: () => helper,
    getEngineStatus: () => engine,
    onState: (state) => states.push({ phase: state.phase, desired: state.desired }),
    appVersion: 'test',
    platform: 'darwin',
    getLanguage: () => 'zh-CN',
    getNetworkSignature: () => signature,
    networkPollMs: 600000,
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
    setSignature: (value) => {
      signature = value
    },
  }
}

describe('TUN controller', () => {
  it('stays disabled in proxy mode without touching the installer', async () => {
    const harness = makeHarness()
    const state = await harness.controller.init(false)
    expect(state.phase).toBe('disabled')
    expect(state.desired).toBe(false)
    expect(harness.helper.connectCalls).toBe(0)
    expect(harness.installer.ensureCalls).toBe(0)
  })

  it('never auto-installs on startup when the helper is missing', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.installer.installation = null
    const state = await harness.controller.init(true)
    expect(state.phase).toBe('pending')
    expect(state.reason).toBe('helperNotInstalled')
    expect(harness.installer.ensureCalls).toBe(0)
    expect(harness.helper.connectCalls).toBe(0)
  })

  it('waits for an explicit retry before replacing an incompatible helper', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.helper.connectFailures = [
      new TunHelperClientError('protocol_mismatch', 'old helper protocol'),
    ]
    const pending = await harness.controller.init(true)
    expect(pending.phase).toBe('pending')
    expect(pending.reason).toBe('protocolMismatch')
    expect(harness.installer.ensureCalls).toBe(0)

    harness.setEngine(onlineStatus)
    const retried = await harness.controller.enable({ allowInstall: true })
    expect(retried.phase).toBe('active')
    expect(harness.installer.ensureOptions).toEqual([{ force: true }])
  })

  it('restores leftover capture on startup but waits for the engine', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.helper.statusState = helperStatus({
      state: 'active',
      config: {
        socks_addr: '127.0.0.1:1080',
        egress_cidrs: ['10.10.0.0/24'],
        udp_enabled: true,
        dns_fallback: true,
        dns_suffixes: [],
      },
    })
    const state = await harness.controller.init(true)
    expect(harness.helper.restores).toBe(1)
    expect(state.phase).toBe('pending')
    expect(state.reason).toBe('engineOffline')
    expect(harness.installer.ensureCalls).toBe(0)
  })

  it('applies gateway egress and DNS settings when the engine is online', async () => {
    const harness = makeHarness({
      trafficMode: 'tun',
      tunDnsFallback: false,
      tunDnsSuffixes: ['corp.lan'],
      udpEnabled: false,
    })
    harness.setEngine(onlineStatus)
    const state = await harness.controller.init(true)
    expect(state.phase).toBe('active')
    expect(state.egressCidrs).toEqual(['10.10.0.0/23'])
    expect(state.interfaceName).toBe('utun7')
    expect(state.fakeIpCidr).toBe(TUN_FIXED.fakeIpCidr)
    expect(state.dnsAddr).toBe(TUN_FIXED.dnsAddr)
    expect(harness.helper.applied).toEqual([
      {
        socks_addr: '127.0.0.1:1080',
        egress_cidrs: ['10.10.0.0/23'],
        udp_enabled: false,
        dns_fallback: false,
        dns_suffixes: ['corp.lan'],
      },
    ])
    expect(harness.installer.ensureCalls).toBe(0)
  })

  it('warns when UDP is enabled with multiple gateways', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine({
      ...onlineStatus,
      gateways: [
        ...(onlineStatus.gateways ?? []),
        { peer_id: 'peer-b', network_uid: 2, egress_cidrs: ['10.20.0.0/24'] },
      ],
    })
    const state = await harness.controller.init(true)
    expect(state.warnings?.map((warning) => warning.code)).toContain('udpSingleGateway')
  })

  it('installs only on an explicit enable', async () => {
    const harness = makeHarness()
    harness.installer.installation = null
    harness.setEngine(onlineStatus)
    const state = await harness.controller.enable({ allowInstall: true })
    expect(harness.installer.ensureCalls).toBe(1)
    expect(harness.helper.connectCalls).toBe(1)
    expect(state.phase).toBe('active')
    expect(harness.settings.load().trafficMode).toBe('proxy')
  })

  it('replaces an incompatible installed helper during the explicit enable', async () => {
    const harness = makeHarness()
    harness.setEngine(onlineStatus)
    harness.helper.connectFailures = [
      new TunHelperClientError('protocol_mismatch', 'old helper protocol'),
    ]
    const state = await harness.controller.enable({ allowInstall: true })
    expect(state.phase).toBe('active')
    expect(harness.installer.ensureCalls).toBe(2)
    expect(harness.installer.ensureOptions).toEqual([undefined, { force: true }])
  })

  it('keeps the TUN intent when the explicit install is cancelled', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.installer.installation = null
    harness.installer.ensureError = new TunInstallerError('cancelled', '用户取消了授权')
    harness.setEngine(onlineStatus)
    const state = await harness.controller.enable({ allowInstall: true })
    expect(state.phase).toBe('error')
    expect(state.reason).toBe('permissionDenied')
    expect(state.desired).toBe(true)
    expect(state.message).toContain('用户取消了授权')
  })

  it('restores then re-applies when the helper reports restore_required', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    harness.helper.applyFailures = [
      new TunHelperClientError('restore_required', 'restore first'),
    ]
    const state = await harness.controller.init(true)
    expect(state.phase).toBe('active')
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.applied).toHaveLength(1)
  })

  it('reports route conflicts without overwriting them', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    harness.helper.applyFailures = [
      new TunHelperClientError('route_conflict', 'route already exists'),
    ]
    const state = await harness.controller.init(true)
    expect(state.phase).toBe('error')
    expect(state.reason).toBe('routeConflict')
    expect(state.message).toContain('route already exists')
  })

  it('restores capture when the engine goes offline but keeps the intent', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    expect(harness.controller.getState().phase).toBe('active')

    harness.setEngine(offlineStatus)
    await harness.controller.syncEngine(offlineStatus)
    const state = harness.controller.getState()
    expect(state.phase).toBe('pending')
    expect(state.reason).toBe('engineOffline')
    expect(state.desired).toBe(true)
    expect(harness.helper.restores).toBe(1)
    expect(harness.settings.load().trafficMode).toBe('tun')
  })

  it('does not re-apply when engine input is unchanged', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    await harness.controller.syncEngine(onlineStatus)
    expect(harness.helper.applied).toHaveLength(1)
  })

  it('applies DNS/UDP setting changes to an active capture', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    expect(harness.helper.applied).toHaveLength(1)

    const current = harness.settings.load()
    harness.settings.save({ ...current, tunDnsFallback: false, tunDnsSuffixes: ['corp.lan'] })
    await harness.controller.applySettings()
    expect(harness.helper.applied).toHaveLength(2)
    expect(harness.helper.applied[1]).toMatchObject({
      dns_fallback: false,
      dns_suffixes: ['corp.lan'],
    })
    expect(harness.controller.getState().phase).toBe('active')
  })

  it('disables and closes the helper after a successful restore', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    const state = await harness.controller.disable()
    expect(state.phase).toBe('disabled')
    expect(state.desired).toBe(false)
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.closed).toBe(true)
  })

  it('stays in conflict and keeps the helper when restore conflicts', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    harness.helper.restoreStatus = helperStatus({
      state: 'conflict',
      conflicts: ['route changed externally'],
    })
    const state = await harness.controller.disable()
    expect(state.phase).toBe('conflict')
    expect(state.conflicts).toEqual(['route changed externally'])
    expect(state.message).toContain('route changed externally')
    expect(harness.helper.closed).toBe(false)
  })

  it('restores and re-applies after a network change', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    expect(harness.helper.applied).toHaveLength(1)

    harness.setSignature('net-b')
    await harness.controller.checkNetworkChange()
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.applied).toHaveLength(2)
    expect(harness.controller.getState().phase).toBe('active')
  })

  it('restores on suspend and re-applies on resume', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)

    const suspended = await harness.controller.suspend('systemSleep')
    expect(suspended.phase).toBe('suspended')
    expect(suspended.desired).toBe(true)
    expect(harness.helper.restores).toBe(1)

    const resumed = await harness.controller.resume()
    expect(resumed.phase).toBe('active')
    expect(harness.helper.applied).toHaveLength(2)
  })

  it('restores before quit and closes the helper regardless', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    harness.helper.restoreError = new Error('restore timeout')
    await harness.controller.prepareForQuit()
    expect(harness.helper.restores).toBe(1)
    expect(harness.helper.closed).toBe(true)
  })

  it('marks the capture pending when the helper connection drops', async () => {
    const harness = makeHarness({ trafficMode: 'tun' })
    harness.setEngine(onlineStatus)
    await harness.controller.init(true)
    harness.helper.fireClose()
    const state = harness.controller.getState()
    expect(state.phase).toBe('pending')
    expect(state.reason).toBe('helperUnavailable')
    await harness.controller.prepareForQuit()
  })
})
