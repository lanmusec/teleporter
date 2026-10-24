import { StrictMode, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Button, ConfigProvider } from 'antd'
import { LogoutOutlined } from '@ant-design/icons'
import '@fontsource-variable/sora'
import '@fontsource/ibm-plex-sans/latin-400.css'
import '@fontsource/ibm-plex-sans/latin-500.css'
import '@fontsource/ibm-plex-sans/latin-600.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import '@fontsource/ibm-plex-mono/latin-500.css'
import { Brand, StatusPill } from './components'
import { I18nProvider, useI18n } from './i18n'
import { antdLocales, theme } from './theme'
import HomePage from './pages/HomePage'
import NetworksPage from './pages/NetworksPage'
import DevicePage from './pages/DevicePage'
import SettingsPage from './pages/SettingsPage'
import LogsPage from './pages/LogsPage'
import BindPage from './pages/BindPage'
import { DEFAULT_SETTINGS } from '../../src/shared/defaults'
import { normalizeLanguage, type MessageKey } from '../../src/shared/i18n'
import { DEFAULT_TUN_STATE } from '../../src/shared/tun'
import type {
  EngineStatus,
  LogEntry,
  SystemProxyState,
  TeleporterAPI,
  TrafficMode,
  TrafficModeState,
  TunState,
} from '../../src/shared/types'
import './styles.css'

const language = normalizeLanguage(new URLSearchParams(location.search).get('lang'))
const demoMode: TrafficMode =
  new URLSearchParams(location.search).get('mode') === 'tun' ? 'tun' : 'proxy'

const demoStatus: EngineStatus = {
  state: 'online',
  socks_addr: '127.0.0.1:1080',
  http_addr: '127.0.0.1:1081',
  device_id: 12,
  user_id: 3,
  peer_id: '12D3KooWSoQNtMoEWu49Cv3hMeczTk9V1Ydd2eoJDtDmJrKXKUTf',
  credential_expires_at: Math.floor(Date.now() / 1000) + 2700,
  networks: [
    { uid: 4, id: 'lab', name: '研发实验室', policy_revision: 18 },
    { uid: 9, id: 'office', name: '办公室网络', policy_revision: 22 },
  ],
  gateways: [
    {
      peer_id: '12D3KooWQCMm1QGyL4pEf363xBNyRkckJAPjUEeaAyWXt2cpbfwe',
      network_uid: 4,
      addrs: ['/ip4/203.0.113.7/udp/4001/quic-v1'],
      relay_addrs: ['/ip4/198.51.100.9/udp/4002/quic-v1/p2p/relay/p2p-circuit'],
      egress_cidrs: ['192.168.10.0/24', '10.10.0.0/16'],
      version: '0.4.0',
    },
    {
      peer_id: '12D3KooWBUDLGdrC3oVyR286WBt4MNZ4hjZrHP7qaLTTYGCTD7oC',
      network_uid: 9,
      addrs: ['/ip4/203.0.113.18/udp/4001/quic-v1'],
      egress_cidrs: ['10.20.0.0/16'],
      version: '0.4.0',
    },
  ],
  traffic_up: 18_432_110,
  traffic_down: 152_880_900,
}

const demoProxy: SystemProxyState = {
  desired: true,
  phase: 'active',
  helperVersion: '0.4.0',
  httpAddr: demoStatus.http_addr,
  socksAddr: demoStatus.socks_addr,
}

const demoTun: TunState =
  demoMode === 'tun'
    ? {
        desired: true,
        phase: 'active',
        helperVersion: '0.4.0',
        interfaceName: 'utun9',
        socksAddr: demoStatus.socks_addr,
        egressCidrs: ['10.10.0.0/16', '10.20.0.0/16'],
        fakeIpCidr: '198.18.0.0/16',
        dnsAddr: '198.18.0.2:53',
        warnings: [{ code: 'udpSingleGateway' }],
      }
    : DEFAULT_TUN_STATE
const demoModeState: TrafficModeState = { mode: demoMode, switching: false }

const demoLogs: LogEntry[] = [
  { at: Date.now() - 22000, source: 'engine', level: 'info', message: 'teleporter engine starting version=0.4.0' },
  { at: Date.now() - 21000, source: 'engine', level: 'info', message: 'proxy protocol serving protocol=/teleporter/proxy/1.0.0' },
  { at: Date.now() - 18000, source: 'engine', level: 'info', message: 'registered with tcenter egress_cidrs=[192.168.10.0/24] proxy_acl=2' },
  { at: Date.now() - 12000, source: 'engine', level: 'info', message: 'proxy connect user_id=3 device_id=12 protocol=tcp target=192.168.10.21:443' },
  { at: Date.now() - 8000, source: 'engine', level: 'info', message: 'proxy close bytes_up=1820 bytes_down=48620 duration=4.6s via=direct' },
]

window.teleporter = {
  copyText: async () => undefined,
} as unknown as TeleporterAPI

const pages = {
  home: HomePage,
  networks: NetworksPage,
  device: DevicePage,
  settings: SettingsPage,
  logs: LogsPage,
} as const

type PageKey = keyof typeof pages

function Preview() {
  const { t } = useI18n()
  const params = new URLSearchParams(location.search)
  const requested = params.get('page')
  const [page, setPage] = useState<PageKey | 'bind'>(
    requested === 'bind' ? 'bind' : requested && requested in pages ? (requested as PageKey) : 'home',
  )
  const identity = { center: '/ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3KooWTcenter', deviceName: '办公笔记本' }
  const noop = async () => undefined
  const noopProxy = async () => demoProxy
  const noopMode = async () => demoModeState
  const noopTun = async () => demoTun
  const bindState = params.get('state')
  if (page === 'bind') {
    return (
      <BindPage
        identity={bindState === 'rebind' ? identity : null}
        status={
          bindState === 'rebind'
            ? { state: 'unauthorized', last_error: '凭据已失效', traffic_up: 0, traffic_down: 0 }
            : { state: 'stopped', traffic_up: 0, traffic_down: 0 }
        }
        settings={{ ...DEFAULT_SETTINGS, language, center: identity.center }}
        encryptionAvailable
        loggedOut={bindState === 'loggedOut'}
        systemProxy={{ desired: false, phase: 'disabled' }}
        defaultDeviceName="mac-2.local"
        onEnroll={noop}
        onLogout={noop}
        onLanguageChange={async (next) => {
          const params = new URLSearchParams(location.search)
          params.set('lang', next)
          location.search = params.toString()
        }}
      />
    )
  }
  return (
    <div className="app-shell">
      <aside className="rail">
        <Brand />
        <div className="rail__status">
          <StatusPill state={demoStatus.state} />
          <div className="mono rail__proxy">{demoStatus.socks_addr}</div>
          <div className="mono rail__proxy rail__proxy--http">{demoStatus.http_addr}</div>
          <span className="kicker">{t('app.localProxies')}</span>
        </div>
        <nav className="rail__nav">
          {(Object.keys(pages) as PageKey[]).map((key) => (
            <button type="button" key={key} className={`nav-link${page === key ? ' is-active' : ''}`} onClick={() => setPage(key)}>
              <span className="nav-link__icon">{key.slice(0, 1).toUpperCase()}</span>
              <span>{t(NAV_KEYS[key])}</span>
            </button>
          ))}
        </nav>
        <div className="rail__bottom">
          <div className="rail__account">
            <div className="rail__account-head">
              <span className="kicker">{t('account.signedInDevice')}</span>
              <span className="rail__account-name">办公笔记本</span>
            </div>
            <Button type="text" size="small" danger block icon={<LogoutOutlined />}>
              {t('account.logout')}
            </Button>
          </div>
          <div className="rail__foot">tporter 0.4.0</div>
        </div>
      </aside>
      <main className="main">
        {page === 'home' && (
          <HomePage
            status={demoStatus}
            mode={demoModeState.mode}
            tun={demoTun}
            systemProxy={demoProxy}
            traffic={{ up: demoStatus.traffic_up, down: demoStatus.traffic_down, rateUp: 42_100, rateDown: 380_000 }}
            onConnect={noop}
            onDisconnect={noop}
            onRefresh={noop}
          />
        )}
        {page === 'networks' && <NetworksPage status={demoStatus} />}
        {page === 'device' && (
          <DevicePage identity={identity} status={demoStatus} onRefresh={noop} />
        )}
        {page === 'settings' && (
          <SettingsPage
            identity={identity}
            settings={{
              ...DEFAULT_SETTINGS,
              language,
              center: identity.center,
              deviceName: identity.deviceName,
              trafficMode: demoModeState.mode,
            }}
            status={demoStatus}
            mode={demoModeState.mode}
            switching={false}
            tun={demoTun}
            systemProxy={demoProxy}
            version="0.4.0"
            platform="linux"
            onSave={noop}
            onSetTrafficMode={noopMode}
            onUninstallTunHelper={noopTun}
            onSetSystemProxy={noopProxy}
            onUninstallSystemProxy={noopProxy}
          />
        )}
        {page === 'logs' && <LogsPage logs={demoLogs} onReload={noop} />}
      </main>
    </div>
  )
}

const NAV_KEYS: Record<PageKey, MessageKey> = {
  home: 'nav.home',
  networks: 'nav.networks',
  device: 'nav.device',
  settings: 'nav.settings',
  logs: 'nav.logs',
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ConfigProvider locale={antdLocales[language]} theme={theme}>
      <I18nProvider language={language}>
        <Preview />
      </I18nProvider>
    </ConfigProvider>
  </StrictMode>,
)
