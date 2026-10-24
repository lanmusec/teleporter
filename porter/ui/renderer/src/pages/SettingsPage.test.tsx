// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import SettingsPage from './SettingsPage'
import { I18nProvider } from '../i18n'
import { DEFAULT_SETTINGS } from '../../../src/shared/defaults'
import { DEFAULT_TUN_STATE } from '../../../src/shared/tun'
import type {
  AppSettings,
  EngineStatus,
  SystemProxyState,
  TrafficModeState,
  TunState,
} from '../../../src/shared/types'

const settings: AppSettings = {
  ...DEFAULT_SETTINGS,
  center: '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWcenter',
  deviceName: 'mac-2.local',
}

const identity = { center: settings.center, deviceName: settings.deviceName }

const status: EngineStatus = {
  state: 'online',
  socks_addr: '127.0.0.1:1080',
  http_addr: '127.0.0.1:1081',
  traffic_up: 0,
  traffic_down: 0,
  gateways: [
    {
      peer_id: '12D3KooWQCMm1QGyL4pEf363xBNyRkckJAPjUEeaAyWXt2cpbfwe',
      network_uid: 1,
      egress_cidrs: ['10.10.0.0/16'],
    },
  ],
}

const proxy: SystemProxyState = { desired: false, phase: 'disabled' }

const activeTun: TunState = {
  desired: true,
  phase: 'active',
  helperVersion: 'tun-helper-1',
  interfaceName: 'utun9',
  socksAddr: '127.0.0.1:1080',
  egressCidrs: ['10.10.0.0/16', '10.20.0.0/16'],
  fakeIpCidr: '198.18.0.0/16',
  dnsAddr: '198.18.0.2:53',
}

function renderSettings(overrides: Partial<Parameters<typeof SettingsPage>[0]> = {}) {
  const onSave = vi.fn(async (_patch: Partial<AppSettings>) => undefined)
  const onSetTrafficMode = vi.fn(async () => ({ mode: 'tun', switching: false }) as TrafficModeState)
  const onUninstallTunHelper = vi.fn(async () => activeTun)
  const onSetSystemProxy = vi.fn(async () => proxy)
  const onUninstallSystemProxy = vi.fn(async () => proxy)
  render(
    <I18nProvider language="zh-CN">
      <SettingsPage
        identity={identity}
        settings={settings}
        status={status}
        mode="proxy"
        switching={false}
        tun={DEFAULT_TUN_STATE}
        systemProxy={proxy}
        version="0.4.0"
        platform="darwin"
        onSave={onSave}
        onSetTrafficMode={onSetTrafficMode}
        onUninstallTunHelper={onUninstallTunHelper}
        onSetSystemProxy={onSetSystemProxy}
        onUninstallSystemProxy={onUninstallSystemProxy}
        {...overrides}
      />
    </I18nProvider>,
  )
  return { onSave, onSetTrafficMode, onUninstallTunHelper }
}

describe('SettingsPage access mode', () => {
  beforeEach(() => {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: () => undefined,
        removeListener: () => undefined,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        dispatchEvent: () => false,
      }),
    })
    globalThis.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  })

  afterEach(cleanup)

  it('shows proxy mode with the system proxy panel and switches on click', async () => {
    const { onSetTrafficMode } = renderSettings()
    const proxyRadio = screen.getByRole('radio', { name: /代理模式/ })
    const tunRadio = screen.getByRole('radio', { name: /TUN 模式/ })
    expect(proxyRadio.getAttribute('aria-checked')).toBe('true')
    expect(tunRadio.getAttribute('aria-checked')).toBe('false')
    expect(screen.getByRole('heading', { name: '系统代理' })).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'TUN 捕获' })).toBeNull()

    fireEvent.click(tunRadio)
    await waitFor(() => expect(onSetTrafficMode).toHaveBeenCalledWith('tun'))
  })

  it('shows TUN details instead of the system proxy panel in TUN mode', () => {
    renderSettings({ mode: 'tun', settings: { ...settings, trafficMode: 'tun' }, tun: activeTun })
    expect(screen.getByRole('radio', { name: /TUN 模式/ }).getAttribute('aria-checked')).toBe('true')
    expect(screen.getByRole('heading', { name: 'TUN 捕获' })).toBeTruthy()
    expect(screen.queryByRole('heading', { name: '系统代理' })).toBeNull()
    expect(screen.getByText('utun9')).toBeTruthy()
    expect(screen.getByText('2 个网段')).toBeTruthy()
    expect(screen.getByText('198.18.0.2:53')).toBeTruthy()
    expect(screen.getByText('198.18.0.0/16')).toBeTruthy()
    expect(screen.getByText('1280')).toBeTruthy()
    expect(screen.getByText('10.10.0.0/16')).toBeTruthy()
    expect(screen.getByRole('button', { name: '移除 TUN 组件' })).toBeTruthy()
  })

  it('retries TUN capture without a save action', async () => {
    const { onSetTrafficMode } = renderSettings({
      mode: 'tun',
      settings: { ...settings, trafficMode: 'tun' },
      tun: { ...activeTun, phase: 'pending', reason: 'engineOffline', interfaceName: undefined },
    })
    fireEvent.click(screen.getByRole('button', { name: '重试 / 安装' }))
    await waitFor(() => expect(onSetTrafficMode).toHaveBeenCalledWith('tun'))
  })

  it('reports a blocked helper removal when capture could not be restored', async () => {
    const onUninstall = vi.fn(async () => ({
      ...activeTun,
      phase: 'conflict' as const,
      conflicts: ['route changed externally'],
    }))
    renderSettings({
      mode: 'tun',
      settings: { ...settings, trafficMode: 'tun' },
      tun: activeTun,
      onUninstallTunHelper: onUninstall,
    })
    fireEvent.click(screen.getByRole('button', { name: '移除 TUN 组件' }))
    // Ant Design auto-inserts a space between the two CJK characters of "移除".
    const popconfirm = await screen.findByRole('tooltip')
    fireEvent.click(within(popconfirm).getByRole('button', { name: /移\s*除/ }))
    await waitFor(() => expect(onUninstall).toHaveBeenCalledTimes(1))
    expect(
      await screen.findByText('TUN 捕获尚未完全恢复，未移除组件。请处理冲突后重试。'),
    ).toBeTruthy()
  })

  it('saves TUN DNS options but never writes trafficMode', async () => {
    const { onSave } = renderSettings({
      mode: 'tun',
      settings: { ...settings, trafficMode: 'tun' },
      tun: activeTun,
    })
    fireEvent.click(screen.getByRole('button', { name: '保存设置' }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    const patch = onSave.mock.calls[0][0] as Partial<AppSettings>
    expect(patch).not.toHaveProperty('trafficMode')
    expect(patch.tunDnsFallback).toBe(true)
    expect(patch.tunDnsSuffixes).toEqual([])
  })

  it('disables the TUN choice on unsupported platforms but keeps proxy selectable', () => {
    renderSettings({ tun: { ...DEFAULT_TUN_STATE, phase: 'unsupported' } })
    const tunRadio = screen.getByRole('radio', { name: /TUN 模式/ }) as HTMLButtonElement
    const proxyRadio = screen.getByRole('radio', { name: /代理模式/ }) as HTMLButtonElement
    expect(tunRadio.disabled).toBe(true)
    expect(proxyRadio.disabled).toBe(false)
  })
})
