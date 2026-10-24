// @vitest-environment jsdom
import { beforeEach, describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '../i18n'
import HomePage from './HomePage'
import type { EngineStatus } from '../../../src/shared/types'

const status: EngineStatus = {
  state: 'online',
  socks_addr: '127.0.0.1:1080',
  http_addr: '127.0.0.1:1081',
  device_id: 1,
  user_id: 2,
  peer_id: '12D3KooWSoQNtMoEWu49Cv3hMeczTk9V1Ydd2eoJDtDmJrKXKUTf',
  credential_expires_at: Math.floor(Date.now() / 1000) + 3600,
  networks: [{ uid: 1, id: 'net-a', name: '研发网络', policy_revision: 3 }],
  gateways: [],
  traffic_up: 1024,
  traffic_down: 2048,
}

describe('HomePage localization', () => {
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

  it('renders the English interface', () => {
    const noop = async () => undefined
    render(
      <I18nProvider language="en">
        <HomePage
          status={status}
          systemProxy={{ desired: true, phase: 'active' }}
          traffic={{ up: 1024, down: 2048, rateUp: 100, rateDown: 200 }}
          onConnect={noop}
          onDisconnect={noop}
          onRefresh={noop}
        />
      </I18nProvider>,
    )
    expect(screen.getByText('Signal online.')).toBeTruthy()
    expect(screen.getByText('Networks')).toBeTruthy()
    expect(screen.getByText(/System proxy: On/)).toBeTruthy()
    expect(screen.getByText('Disconnect')).toBeTruthy()
  })
})
