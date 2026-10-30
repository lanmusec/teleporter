// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { I18nProvider } from '../i18n'
import HomePage from './HomePage'
import type { EngineStatus, HelperState, ReconnectState } from '../../../src/shared/types'

const status: EngineStatus = {
  state: 'online',
  virtual_ip: '10.240.0.9',
  policy_revision: 12,
  credential_expires_at: Math.floor(Date.now() / 1000) + 3600,
  networks: [{ uid: 7, id: 'net-a', name: 'Office', policy_revision: 12 }],
  routes: [
    {
      virtual_prefix: '10.241.1.0/24',
      network_uid: 7,
      gateway_peer: '12D3KooWSGpuGgsQfXsgTkRwJ4FJvPzJz5FLpZQw7z6kKk4hM3nA',
      gateway_display_name: 'Office gateway',
      relay_addrs: ['/ip4/203.0.113.7/udp/4001/quic-v1/p2p/12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust'],
    },
  ],
  access_grants: [
    {
      id: 1,
      name: 'File server',
      virtual_address: '10.241.1.90',
      real_address: '192.168.1.90',
      access_address: '192.168.1.90',
      access_mode: 'real',
      network_uid: 7,
      region: 'site-a',
      route_state: 'active',
    },
    {
      id: 2,
      name: 'Legacy NAS',
      virtual_address: '10.241.1.91',
      real_address: '192.168.1.91',
      access_address: '10.241.1.91',
      access_mode: 'virtual',
      network_uid: 7,
      region: 'site-a',
      conflict: true,
      route_state: 'fallback',
      reason: 'local_route_conflict',
    },
  ],
  gateways: [
    {
      peer_id: '12D3KooWSGpuGgsQfXsgTkRwJ4FJvPzJz5FLpZQw7z6kKk4hM3nA',
      display_name: 'Office gateway',
      network_uid: 7,
      region: 'site-a',
      relay_addrs: ['/ip4/203.0.113.7/udp/4001/quic-v1/p2p/12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust'],
      forward_mode: 'nat',
    },
  ],
  active_relay: '/ip4/203.0.113.7/udp/4001/quic-v1/p2p/12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust',
  active_relay_name: 'Edge Relay',
  relay_names: {
    '/ip4/203.0.113.7/udp/4001/quic-v1/p2p/12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust': 'Edge Relay',
  },
  capture_state: 'helper:tpovl0',
  traffic_up: 1024,
  traffic_down: 2048,
}

const idleReconnect: ReconnectState = { phase: 'idle', attempt: 0, maxAttempts: 5 }

afterEach(cleanup)

function renderHome(
  helper: HelperState = { phase: 'ready' },
  override: Partial<EngineStatus> = {},
  reconnect: ReconnectState = idleReconnect,
) {
  const noop = vi.fn(async () => undefined)
  render(
    <I18nProvider language="en">
      <HomePage
        status={{ ...status, ...override }}
        reconnect={reconnect}
        helper={helper}
        traffic={{ up: 1024, down: 2048, rateUp: 0, rateDown: 0 }}
        onConnect={noop}
        onDisconnect={noop}
        onCancel={noop}
        onRefresh={noop}
        onViewLogs={vi.fn()}
      />
    </I18nProvider>,
  )
}

describe('HomePage overlay view', () => {
  it('shows accessible resources and keeps overlay routes in technical details', () => {
    renderHome()
    expect(screen.getByText('Overlay connected')).toBeTruthy()
    expect(screen.getAllByText('10.240.0.9').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Accessible resources').length).toBeGreaterThan(0)
    expect(screen.getByText('File server')).toBeTruthy()
    expect(screen.getAllByText(/10\.241\.1\.90/).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/192\.168\.1\.90/).length).toBeGreaterThan(0)
    expect(screen.getAllByText('Real address').length).toBeGreaterThan(0)
    expect(screen.getByText('Virtual 10.241.1.90')).toBeTruthy()
    expect(screen.getByText('10.241.1.0/24')).toBeTruthy()
    expect(screen.getAllByText('Office').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Office gateway').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Edge Relay').length).toBeGreaterThan(0)
    expect(screen.getByText('Relay · Edge Relay')).toBeTruthy()
    expect(screen.getByText(/helper · tpovl0/)).toBeTruthy()
    expect(screen.getAllByText(/site-a/).length).toBeGreaterThan(0)

    expect(screen.getByText('Technical details')).toBeTruthy()
    const details = screen.getByText('Overlay virtual routes').closest('details') as HTMLDetailsElement | null
    expect(details).toBeTruthy()
    expect(details?.open).toBe(false)
    expect(
      screen.getByText(
        'These are overlay routing ranges only. Actual access is determined by the access grants above.',
      ),
    ).toBeTruthy()
  })

  it('shows virtual fallback, real address and conflicts for affected accessible resources', () => {
    renderHome()
    expect(screen.getAllByText('Virtual address').length).toBeGreaterThan(0)
    expect(screen.getAllByText('10.241.1.91').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Real 192.168.1.91').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Fell back to virtual').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Real address conflict').length).toBeGreaterThan(0)
  })

  it('shows the empty accessible-resource hint when nothing is granted', () => {
    renderHome({ phase: 'ready' }, { access_grants: [] })
    expect(screen.getByText('The center has not granted any accessible resources yet.')).toBeTruthy()
  })

  it('surfaces a missing helper when capture is disabled', () => {
    renderHome({ phase: 'error', message: 'authorization cancelled' }, { capture_state: 'disabled' })
    expect(screen.getByText('Local capture unavailable')).toBeTruthy()
    expect(screen.getByText('authorization cancelled')).toBeTruthy()
  })

  it('uses initial-connection wording before the first successful session', () => {
    renderHome({ phase: 'ready' }, { state: 'error' }, {
      phase: 'retrying',
      attempt: 1,
      maxAttempts: 5,
      nextRetryAt: Date.now() + 2000,
      reason: 'No gateway or relay is available.',
      initial: true,
    })
    expect(screen.getByText('Connection failed, retrying')).toBeTruthy()
  })

  it('shows a gateway-unreachable warning while the session is online', () => {
    const gatewayPeer = status.gateways![0].peer_id
    renderHome({ phase: 'ready' }, {
      gateway_states: [{ peer_id: gatewayPeer, state: 'retrying' }],
    })
    expect(screen.getAllByText('Gateway unreachable').length).toBeGreaterThan(0)
    expect(screen.getByText('1 gateway(s) unreachable')).toBeTruthy()
    expect(screen.getAllByText(/The data channel to Office gateway/).length).toBeGreaterThan(0)
    expect(screen.getAllByText('Gateway unreachable').length).toBeGreaterThan(1)
  })

  it('shows the connecting state with a cancel action', () => {
    renderHome({ phase: 'ready' }, { state: 'connecting' }, {
      phase: 'connecting',
      attempt: 0,
      maxAttempts: 5,
    })
    expect(screen.getByText('Connecting to the overlay')).toBeTruthy()
    expect(screen.getByText('Cancel connection')).toBeTruthy()
    expect(screen.queryByText('Overlay connected')).toBeNull()
  })

  it('shows the retry countdown and immediate retry action', () => {
    renderHome({ phase: 'ready' }, { state: 'error' }, {
      phase: 'retrying',
      attempt: 2,
      maxAttempts: 5,
      nextRetryAt: Date.now() + 8000,
      reason: 'Cannot reach the center or relay.',
    })
    expect(screen.getByText('Connection lost, retrying')).toBeTruthy()
    expect(screen.getByText(/Retry 2/)).toBeTruthy()
    expect(screen.getByText('Retry now')).toBeTruthy()
    expect(screen.getByText('Disconnect')).toBeTruthy()
    expect(screen.getByText('Cannot reach the center or relay.')).toBeTruthy()
  })

  it('shows the exhausted retry failure with a reason and recovery actions', () => {
    renderHome({ phase: 'ready' }, { state: 'error' }, {
      phase: 'failed',
      attempt: 5,
      maxAttempts: 5,
      reason: 'Cannot reach the center or relay.',
      failedAt: Date.now(),
    })
    expect(screen.getByText('Cannot connect to the overlay')).toBeTruthy()
    expect(screen.getByText('Automatic retries exhausted after 5 attempts')).toBeTruthy()
    expect(screen.getByText('Reconnect')).toBeTruthy()
    expect(screen.getByText('View logs')).toBeTruthy()
    expect(screen.getAllByText(/Cannot reach the center or relay\./).length).toBeGreaterThan(0)
  })
})
