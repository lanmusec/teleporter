import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Button, ConfigProvider, Popconfirm, Spin, message } from 'antd'
import {
  ApiOutlined,
  CloudServerOutlined,
  DashboardOutlined,
  FileTextOutlined,
  LaptopOutlined,
  LogoutOutlined,
  SettingOutlined,
} from '@ant-design/icons'
import { Brand, StatusPill } from './components'
import { I18nProvider, useI18n } from './i18n'
import { antdLocales, theme } from './theme'
import { DEFAULT_SETTINGS } from '../../src/shared/defaults'
import {
  createTranslator,
  normalizeLanguage,
  type MessageKey,
} from '../../src/shared/i18n'
import {
  DEFAULT_TRAFFIC_MODE_STATE,
  DEFAULT_TUN_STATE,
  normalizeTrafficMode,
} from '../../src/shared/tun'
import type {
  AppSettings,
  EngineEvent,
  EngineStatus,
  EnrollInput,
  IdentitySummary,
  InitState,
  LogEntry,
  SystemProxyState,
  TrafficMode,
  TrafficModeState,
  TunState,
} from '../../src/shared/types'
import BindPage from './pages/BindPage'
import HomePage from './pages/HomePage'
import NetworksPage from './pages/NetworksPage'
import DevicePage from './pages/DevicePage'
import SettingsPage from './pages/SettingsPage'
import LogsPage from './pages/LogsPage'

type PageKey = 'home' | 'networks' | 'device' | 'settings' | 'logs'

const NAV: { key: PageKey; labelKey: MessageKey; icon: React.ReactNode }[] = [
  { key: 'home', labelKey: 'nav.home', icon: <DashboardOutlined /> },
  { key: 'networks', labelKey: 'nav.networks', icon: <CloudServerOutlined /> },
  { key: 'device', labelKey: 'nav.device', icon: <LaptopOutlined /> },
  { key: 'settings', labelKey: 'nav.settings', icon: <SettingOutlined /> },
  { key: 'logs', labelKey: 'nav.logs', icon: <FileTextOutlined /> },
]

const emptyStatus: EngineStatus = { state: 'locked', traffic_up: 0, traffic_down: 0 }
const emptySystemProxy: SystemProxyState = { desired: false, phase: 'disabled' }

function RailAccount({
  identity,
  busy,
  onLogout,
}: {
  identity: IdentitySummary
  busy: boolean
  onLogout: () => Promise<void>
}) {
  const { t } = useI18n()
  return (
    <div className="rail__account">
      <div className="rail__account-head">
        <span className="kicker">{t('account.signedInDevice')}</span>
        <span className="rail__account-name" title={identity.deviceName}>
          {identity.deviceName}
        </span>
      </div>
      <Popconfirm
        title={t('account.logoutTitle')}
        description={t('account.logoutBody')}
        okText={t('account.logout')}
        cancelText={t('account.cancel')}
        placement="right"
        onConfirm={() => void onLogout()}
      >
        <Button type="text" size="small" danger block icon={<LogoutOutlined />} loading={busy}>
          {t('account.logout')}
        </Button>
      </Popconfirm>
    </div>
  )
}

export default function App() {
  const [init, setInit] = useState<InitState | null>(null)
  const [status, setStatus] = useState<EngineStatus>(emptyStatus)
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS)
  const [identity, setIdentity] = useState<IdentitySummary | null>(null)
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [systemProxy, setSystemProxyState] = useState<SystemProxyState>(emptySystemProxy)
  const [tun, setTunState] = useState<TunState>(DEFAULT_TUN_STATE)
  const [trafficMode, setTrafficModeState] = useState<TrafficModeState>(DEFAULT_TRAFFIC_MODE_STATE)
  const [page, setPage] = useState<PageKey>('home')
  const [traffic, setTraffic] = useState({ up: 0, down: 0, rateUp: 0, rateDown: 0 })
  const [loading, setLoading] = useState(true)
  const [loggingOut, setLoggingOut] = useState(false)
  const [justLoggedOut, setJustLoggedOut] = useState(false)

  const language = normalizeLanguage(settings.language)
  const t = useMemo(() => createTranslator(language), [language])
  const tRef = useRef(t)

  useEffect(() => {
    tRef.current = t
  }, [t])

  useEffect(() => {
    document.documentElement.lang = language
  }, [language])

  const applyInit = useCallback((state: InitState) => {
    setInit(state)
    setStatus(state.status)
    setSettings(state.settings)
    setIdentity(state.identity)
    setLogs(state.logs)
    setSystemProxyState(state.systemProxy ?? emptySystemProxy)
    setTunState(state.tun ?? DEFAULT_TUN_STATE)
    setTrafficModeState((prev) => ({
      ...prev,
      mode: normalizeTrafficMode(state.settings.trafficMode),
    }))
    setTraffic({
      up: state.status.traffic_up ?? 0,
      down: state.status.traffic_down ?? 0,
      rateUp: 0,
      rateDown: 0,
    })
  }, [])

  const refreshInit = useCallback(async () => {
    const state = await window.teleporter.init()
    applyInit(state)
    return state
  }, [applyInit])

  useEffect(() => {
    let disposed = false
    void window.teleporter
      .init()
      .then((state) => {
        if (!disposed) applyInit(state)
      })
      .catch((err) => {
        message.error(tRef.current('app.initFailed', { detail: String(err) }))
      })
      .finally(() => {
        if (!disposed) setLoading(false)
      })
    const unsubscribe = window.teleporter.onEvent((event: EngineEvent) => {
      if (event.event === 'status.changed' || event.event === 'device.changed') {
        const next = event.data as EngineStatus
        if (next?.state) {
          setStatus(next)
          setTraffic((t) => ({ ...t, up: next.traffic_up ?? t.up, down: next.traffic_down ?? t.down }))
        }
        return
      }
      if (event.event === 'traffic') {
        const data = event.data as { up?: number; down?: number; total_up?: number; total_down?: number }
        setTraffic({
          up: data.total_up ?? 0,
          down: data.total_down ?? 0,
          rateUp: data.up ?? 0,
          rateDown: data.down ?? 0,
        })
        return
      }
      if (event.event === 'system-proxy.changed') {
        const next = event.data as SystemProxyState
        if (next?.phase) setSystemProxyState(next)
        return
      }
      if (event.event === 'tun.changed') {
        const next = event.data as TunState
        if (next?.phase) setTunState(next)
        return
      }
      if (event.event === 'traffic-mode.changed') {
        const next = event.data as TrafficModeState
        if (next?.mode) {
          setTrafficModeState(next)
          setSettings((prev) =>
            prev.trafficMode === next.mode ? prev : { ...prev, trafficMode: next.mode },
          )
        }
        return
      }
      if (event.event === 'log') {
        const entry = event.data as LogEntry
        if (entry?.at) {
          setLogs((prev) => [...prev.slice(-499), entry])
        }
        return
      }
      if (event.event === 'error') {
        const data = event.data as { message?: string }
        if (data?.message) message.error(data.message)
      }
    })
    return () => {
      disposed = true
      unsubscribe()
    }
  }, [applyInit])

  const enroll = async (input: EnrollInput) => {
    await window.teleporter.enroll(input)
    await refreshInit()
    setJustLoggedOut(false)
    setPage('home')
  }

  const unlock = async () => {
    await window.teleporter.unlock()
    await refreshInit()
  }

  const lock = async () => {
    await window.teleporter.lock()
    await refreshInit()
  }

  const refresh = async () => {
    await window.teleporter.refresh()
    await refreshInit()
  }

  const logout = async () => {
    setLoggingOut(true)
    try {
      const state = await window.teleporter.logout()
      applyInit(state)
      setJustLoggedOut(true)
      setPage('home')
      if (
        state.settings.trafficMode === 'tun' &&
        (state.tun.phase === 'conflict' || state.tun.phase === 'error')
      ) {
        message.warning(
          t('app.loggedOutTunWarning', {
            detail: state.tun.message ?? state.tun.phase,
          }),
        )
      } else if (state.systemProxy.phase === 'error' || state.systemProxy.phase === 'conflict') {
        message.warning(
          t('app.loggedOutProxyWarning', {
            detail: state.systemProxy.message ?? state.systemProxy.phase,
          }),
        )
      } else {
        message.success(t('app.loggedOut'))
      }
    } catch (err) {
      message.error(t('app.logoutFailed', { detail: (err as Error).message }))
    } finally {
      setLoggingOut(false)
    }
  }

  const saveSettings = async (patch: Partial<AppSettings>) => {
    const next = await window.teleporter.updateSettings(patch)
    setSettings(next)
    await refreshInit()
  }

  const setSystemProxy = async (enabled: boolean) => {
    const next = await window.teleporter.setSystemProxy(enabled)
    setSystemProxyState(next)
    return next
  }

  const uninstallSystemProxy = async () => {
    const next = await window.teleporter.uninstallSystemProxyHelper()
    setSystemProxyState(next)
    return next
  }

  const switchTrafficMode = async (mode: TrafficMode) => {
    setTrafficModeState((prev) => ({ ...prev, switching: true }))
    try {
      const next = await window.teleporter.setTrafficMode(mode)
      setTrafficModeState(next)
      setSettings((prev) => ({ ...prev, trafficMode: next.mode }))
      await refreshInit()
      return next
    } finally {
      setTrafficModeState((prev) => ({ ...prev, switching: false }))
    }
  }

  const uninstallTunHelper = async () => {
    const next = await window.teleporter.uninstallTunHelper()
    setTunState(next)
    await refreshInit()
    return next
  }

  const reloadLogs = async () => {
    setLogs(await window.teleporter.getLogs())
  }

  let content: ReactNode
  if (loading) {
    content = (
      <div className="boot-screen">
        <Brand />
        <Spin size="large" />
        <span className="kicker">{t('app.loading')}</span>
      </div>
    )
  } else if (!identity || status.state === 'unauthorized') {
    content = (
      <BindPage
        identity={identity}
        status={status}
        settings={settings}
        encryptionAvailable={init?.encryptionAvailable ?? false}
        loggedOut={justLoggedOut}
        systemProxy={systemProxy}
        defaultDeviceName={init?.defaultDeviceName ?? ''}
        onEnroll={enroll}
        onLogout={logout}
        onLanguageChange={(language) => saveSettings({ language })}
      />
    )
  } else {
    content = (
      <div className="app-shell">
        <aside className="rail">
          <Brand />
          <div className="rail__status">
            <StatusPill state={status.state} />
            <div className="mono rail__proxy">{status.socks_addr || '127.0.0.1:1080'}</div>
            {status.state === 'online' && status.http_addr && (
              <div className="mono rail__proxy rail__proxy--http">HTTP {status.http_addr}</div>
            )}
            {status.state === 'online' && <span className="kicker">{t('app.localProxies')}</span>}
          </div>
          <nav className="rail__nav" aria-label={t('app.navAria')}>
            {NAV.map((item) => (
              <button
                type="button"
                key={item.key}
                className={`nav-link${page === item.key ? ' is-active' : ''}`}
                onClick={() => setPage(item.key)}
              >
                <span className="nav-link__icon">{item.icon}</span>
                <span>{t(item.labelKey)}</span>
              </button>
            ))}
          </nav>
          <div className="rail__bottom">
            <RailAccount identity={identity} busy={loggingOut} onLogout={logout} />
            <div className="rail__foot">
              <ApiOutlined />
              <span>tporter {init?.version}</span>
            </div>
          </div>
        </aside>
        <main className="main">
          {page === 'home' && (
            <HomePage
              status={status}
              mode={trafficMode.mode}
              tun={tun}
              systemProxy={systemProxy}
              traffic={traffic}
              onConnect={unlock}
              onDisconnect={lock}
              onRefresh={refresh}
            />
          )}
          {page === 'networks' && <NetworksPage status={status} />}
          {page === 'device' && (
            <DevicePage identity={identity} status={status} onRefresh={refresh} />
          )}
          {page === 'settings' && (
            <SettingsPage
              identity={identity}
              settings={settings}
              status={status}
              mode={trafficMode.mode}
              switching={trafficMode.switching}
              modeMessage={trafficMode.message}
              tun={tun}
              systemProxy={systemProxy}
              version={init?.version ?? ''}
              platform={init?.platform ?? ''}
              onSave={saveSettings}
              onSetTrafficMode={switchTrafficMode}
              onUninstallTunHelper={uninstallTunHelper}
              onSetSystemProxy={setSystemProxy}
              onUninstallSystemProxy={uninstallSystemProxy}
            />
          )}
          {page === 'logs' && <LogsPage logs={logs} onReload={reloadLogs} />}
        </main>
      </div>
    )
  }

  return (
    <ConfigProvider locale={antdLocales[language]} theme={theme}>
      <I18nProvider language={language}>{content}</I18nProvider>
    </ConfigProvider>
  )
}
