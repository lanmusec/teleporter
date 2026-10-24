// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import BindPage from './BindPage'
import { DEFAULT_SETTINGS } from '../../../src/shared/defaults'
import type { EngineStatus } from '../../../src/shared/types'

const status: EngineStatus = {
  state: 'stopped',
  traffic_up: 0,
  traffic_down: 0,
}

const settings = { ...DEFAULT_SETTINGS, center: '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWcenter' }
const noop = async () => undefined

describe('BindPage', () => {
  afterEach(cleanup)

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

  it('switches to a re-login state after logout', () => {
    render(
      <BindPage
        identity={null}
        status={status}
        settings={settings}
        encryptionAvailable
        loggedOut
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="workstation.local"
        onEnroll={noop}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    expect(screen.getByText('重新登录')).toBeTruthy()
    expect(screen.getByText('已退出登录')).toBeTruthy()
    expect(screen.getByDisplayValue('workstation')).toBeTruthy()
    expect(screen.getByRole('button', { name: /登录并连接/ })).toBeTruthy()
  })

  it('warns when the system proxy could not be restored', () => {
    render(
      <BindPage
        identity={null}
        status={status}
        settings={settings}
        encryptionAvailable
        loggedOut
        systemProxy={{ desired: false, phase: 'conflict', message: 'Wi-Fi: Web Proxy changed' }}
        defaultDeviceName="workstation.local"
        onEnroll={noop}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    expect(screen.getByText('已退出登录，请检查系统代理')).toBeTruthy()
    expect(screen.getByText(/Wi-Fi: Web Proxy changed/)).toBeTruthy()
  })

  it('offers logout for an existing unusable identity', () => {
    render(
      <BindPage
        identity={{ center: settings.center, deviceName: '办公笔记本' }}
        status={{ ...status, state: 'unauthorized', last_error: '凭据已失效' }}
        settings={settings}
        encryptionAvailable
        loggedOut={false}
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="workstation.local"
        onEnroll={noop}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    expect(screen.getByText('重新绑定设备')).toBeTruthy()
    expect(screen.getByRole('button', { name: /退出登录/ })).toBeTruthy()
    expect(screen.getByDisplayValue('办公笔记本')).toBeTruthy()
  })

  it('defaults to the hostname and lets the user opt into a custom name', async () => {
    const enroll = vi.fn(async () => undefined)
    render(
      <BindPage
        identity={null}
        status={status}
        settings={settings}
        encryptionAvailable
        loggedOut={false}
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="workstation.local"
        onEnroll={enroll}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    const name = screen.getByDisplayValue('workstation') as HTMLInputElement
    expect(name.readOnly).toBe(true)

    fireEvent.click(screen.getByRole('button', { name: '自定义' }))
    expect(name.readOnly).toBe(false)
    fireEvent.change(name, { target: { value: ' 定制设备 ' } })
    fireEvent.change(screen.getByLabelText('用户名'), { target: { value: 'alice' } })
    fireEvent.change(screen.getByLabelText('密码'), { target: { value: 'secret' } })
    fireEvent.click(screen.getByRole('button', { name: /绑定并连接/ }))

    await waitFor(() => expect(enroll).toHaveBeenCalledTimes(1))
    expect(enroll).toHaveBeenCalledWith(expect.objectContaining({ username: 'alice', deviceName: '定制设备' }))
  })

  it('shows the current hostname after logout instead of a previously saved name', () => {
    render(
      <BindPage
        identity={null}
        status={status}
        settings={{ ...settings, deviceName: '旧设备名' }}
        encryptionAvailable
        loggedOut
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="workstation.local"
        onEnroll={noop}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    expect(screen.getByDisplayValue('workstation')).toBeTruthy()
    expect(screen.queryByDisplayValue('旧设备名')).toBeNull()
  })

  it('keeps typed credentials when the language setting changes', () => {
    const { rerender } = render(
      <BindPage
        identity={null}
        status={status}
        settings={settings}
        encryptionAvailable
        loggedOut={false}
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="workstation.local"
        onEnroll={noop}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    fireEvent.change(screen.getByLabelText('用户名'), { target: { value: 'alice' } })
    fireEvent.change(screen.getByLabelText('密码'), { target: { value: 'secret' } })

    rerender(
      <BindPage
        identity={null}
        status={status}
        settings={{ ...settings, language: 'en' }}
        encryptionAvailable
        loggedOut={false}
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="workstation.local"
        onEnroll={noop}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    expect(screen.getByDisplayValue('alice')).toBeTruthy()
    expect(screen.getByDisplayValue('secret')).toBeTruthy()
  })

  it('submits the hostname-based name without switching to custom', async () => {
    const enroll = vi.fn(async () => undefined)
    render(
      <BindPage
        identity={null}
        status={status}
        settings={settings}
        encryptionAvailable
        loggedOut={false}
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="workstation.local"
        onEnroll={enroll}
        onLogout={noop}
        onLanguageChange={noop}
      />,
    )
    fireEvent.change(screen.getByLabelText('用户名'), { target: { value: 'alice' } })
    fireEvent.change(screen.getByLabelText('密码'), { target: { value: 'secret' } })
    fireEvent.click(screen.getByRole('button', { name: /绑定并连接/ }))

    await waitFor(() => expect(enroll).toHaveBeenCalledTimes(1))
    expect(enroll).toHaveBeenCalledWith(expect.objectContaining({ deviceName: 'workstation' }))
  })
})
