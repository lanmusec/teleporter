// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import HomePage from './HomePage'
import { DEFAULT_TUN_STATE } from '../../../src/shared/tun'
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
  gateways: [{
    peer_id: '12D3KooWQCMm1QGyL4pEf363xBNyRkckJAPjUEeaAyWXt2cpbfwe',
    network_uid: 1,
    egress_cidrs: ['10.0.0.0/8'],
    latency_ms: 24,
    version: 'test',
  }],
  traffic_up: 1024,
  traffic_down: 2048,
}

describe('HomePage', () => {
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

  it('renders proxy address, gateways and latency', () => {
    const noop = async () => undefined
    render(
      <HomePage
        status={status}
        mode="proxy"
        tun={DEFAULT_TUN_STATE}
        systemProxy={{ desired: true, phase: 'active' }}
        traffic={{ up: 1024, down: 2048, rateUp: 100, rateDown: 200 }}
        onConnect={noop}
        onDisconnect={noop}
        onRefresh={noop}
      />,
    )
    expect(screen.getByText('信号在线。')).toBeTruthy()
    expect(screen.getByText('127.0.0.1:1080')).toBeTruthy()
    expect(screen.getByText('127.0.0.1:1081')).toBeTruthy()
    expect(screen.getByText(/系统代理：已开启/)).toBeTruthy()
    expect(screen.getByText(/24 ms/)).toBeTruthy()
    expect(screen.getByText(/研发网络/)).toBeTruthy()
    expect(screen.getByText('代理模式')).toBeTruthy()
  })

  it('shows TUN capture details and its boundaries instead of the proxy note', () => {
    const noop = async () => undefined
    render(
      <HomePage
        status={status}
        mode="tun"
        tun={{
          desired: true,
          phase: 'active',
          helperVersion: 'tun-helper-1',
          interfaceName: 'utun9',
          socksAddr: '127.0.0.1:1080',
          egressCidrs: ['10.10.0.0/23'],
          fakeIpCidr: '198.18.0.0/16',
          dnsAddr: '198.18.0.2:53',
          warnings: [{ code: 'udpSingleGateway' }],
        }}
        systemProxy={{ desired: true, phase: 'suppressed' }}
        traffic={{ up: 1024, down: 2048, rateUp: 100, rateDown: 200 }}
        onConnect={noop}
        onDisconnect={noop}
        onRefresh={noop}
      />,
    )
    expect(screen.getByText('TUN 模式')).toBeTruthy()
    expect(screen.getByText('已生效')).toBeTruthy()
    expect(screen.getByText(/已捕获 1 个网关网段/)).toBeTruthy()
    expect(screen.getByText('utun9')).toBeTruthy()
    expect(screen.getByText('198.18.0.2:53')).toBeTruthy()
    expect(screen.getByText(/UDP 仅能经默认网关转发/)).toBeTruthy()
    expect(screen.getByText(/TUN 使用边界/)).toBeTruthy()
    expect(screen.queryByText(/系统代理：已开启/)).toBeNull()
  })

  it('surfaces a pending TUN activation message', () => {
    const noop = async () => undefined
    render(
      <HomePage
        status={status}
        mode="tun"
        tun={{
          desired: true,
          phase: 'error',
          reason: 'permissionDenied',
          message: '已取消管理员授权，TUN 捕获未启用',
        }}
        systemProxy={{ desired: true, phase: 'suppressed' }}
        traffic={{ up: 0, down: 0, rateUp: 0, rateDown: 0 }}
        onConnect={noop}
        onDisconnect={noop}
        onRefresh={noop}
      />,
    )
    expect(screen.getByText('异常')).toBeTruthy()
    expect(screen.getByText('已取消管理员授权，TUN 捕获未启用')).toBeTruthy()
  })
})
