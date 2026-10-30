import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource-variable/sora'
import '@fontsource/ibm-plex-sans/latin-400.css'
import '@fontsource/ibm-plex-sans/latin-500.css'
import '@fontsource/ibm-plex-sans/latin-600.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import '@fontsource/ibm-plex-mono/latin-500.css'
import App from './App'
import './styles.css'
import type { EnrollInput, InitState, TeleporterAPI } from '../../src/shared/types'

const relayA = '/ip4/203.0.113.7/udp/4001/quic-v1/p2p/12D3KooWQYV9dGMFoRzNStwpXztXaBUjtPqi6aU76ZgUriHhKust'
const gateway = '12D3KooWSGpuGgsQfXsgTkRwJ4FJvPzJz5FLpZQw7z6kKk4hM3nA'

const state: InitState = {
  version: 'preview',
  platform: 'linux',
  defaultDeviceName: 'workstation',
  encryptionAvailable: true,
  secureStorageDegraded: false,
  reconnect: { phase: 'idle', attempt: 0, maxAttempts: 5 },
  identity: {
    center: '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWLDeNDaaWFQUVcZPCbGKtvcZcJ55LG6p1xt1AE1DHQqJi',
    deviceName: 'workstation',
    deviceId: 42,
    peerId: '12D3KooWSoQNtMoEWu49Cv3hMeczTk9V1Ydd2eoJDtDmJrKXKUTf',
    loggedIn: true,
  },
  settings: {
    language: 'zh-CN',
    center: '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWLDeNDaaWFQUVcZPCbGKtvcZcJ55LG6p1xt1AE1DHQqJi',
    deviceName: 'workstation',
    autoStart: false,
    closeToTray: true,
    relayOnly: false,
  },
  status: {
    state: 'online',
    device_id: 42,
    user_id: 7,
    peer_id: '12D3KooWSoQNtMoEWu49Cv3hMeczTk9V1Ydd2eoJDtDmJrKXKUTf',
    credential_expires_at: Math.floor(Date.now() / 1000) + 3300,
    virtual_ip: '10.240.0.9',
    networks: [{ uid: 7, id: 'net-office', name: 'Office overlay', policy_revision: 12 }],
    routes: [
      {
        virtual_prefix: '10.241.1.0/24',
        network_uid: 7,
        gateway_peer: gateway,
        gateway_display_name: 'Office gateway',
        relay_addrs: [relayA],
      },
      {
        virtual_prefix: '10.242.0.0/16',
        network_uid: 7,
        gateway_peer: gateway,
        gateway_display_name: 'Office gateway',
        relay_addrs: [relayA],
      },
    ],
    access_grants: [
      { id: 1, name: 'File server', virtual_address: '10.241.1.90', network_uid: 7 },
      { id: 2, name: 'Build machine', virtual_address: '10.242.0.15', network_uid: 7 },
    ],
    gateways: [
      {
        peer_id: gateway,
        display_name: 'Office gateway',
        network_uid: 7,
        region: 'site-a',
        relay_addrs: [relayA],
        forward_mode: 'nat',
      },
    ],
    policy_revision: 12,
    active_relay: relayA,
    active_relay_name: 'Shanghai relay 1',
    relay_names: { [relayA]: 'Shanghai relay 1' },
    capture_state: 'helper:tpovl0',
    traffic_up: 12_800_000,
    traffic_down: 48_200_000,
  },
  helper: { phase: 'ready', endpoint: '/run/teleporter-nethelper/control.sock' },
  logs: [
    { at: Date.now() - 3000, source: 'engine', level: 'info', message: 'overlay data stream ready' },
    { at: Date.now() - 2000, source: 'engine', level: 'info', message: 'overlay capture ready' },
    { at: Date.now() - 1000, source: 'app', level: 'info', message: 'net-helper ready' },
  ],
}

const api: TeleporterAPI = {
  init: async () => state,
  enroll: async (_input: EnrollInput) => state.status,
  unlock: async () => state.status,
  lock: async () => ({ ...state.status, state: 'locked' }),
  cancel: async () => ({ ...state.status, state: 'locked' }),
  refresh: async () => state.status,
  logout: async () => ({
    ...state,
    identity: state.identity
      ? { ...state.identity, center: undefined, loggedIn: false }
      : null,
    status: { state: 'stopped', traffic_up: 0, traffic_down: 0 },
  }),
  getLogs: async () => state.logs,
  updateSettings: async (patch) => ({ ...state.settings, ...patch }),
  repairHelper: async () => state.helper,
  quit: async () => undefined,
  copyText: async (text: string) => {
    await navigator.clipboard?.writeText(text).catch(() => undefined)
  },
  onEvent: () => () => undefined,
}

window.teleporter = api

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App initialPage={new URLSearchParams(location.search).get('page') === 'settings' ? 'settings' : 'home'} />
  </StrictMode>,
)
