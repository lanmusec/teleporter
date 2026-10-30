import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Button, ConfigProvider, Popconfirm, Spin, message } from 'antd'
import {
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
import { createTranslator, normalizeLanguage, type MessageKey } from '../../src/shared/i18n'
import { MAX_AUTO_RECONNECT_ATTEMPTS } from '../../src/shared/types'
import type {
  AppSettings,
  EngineEvent,
  EngineStatus,
  EnrollInput,
  HelperState,
  IdentitySummary,
  InitState,
  LogEntry,
  ReconnectState,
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
const emptyHelper: HelperState = { phase: 'not_installed' }
const emptyReconnect: ReconnectState = {
  phase: 'idle',
  attempt: 0,
  maxAttempts: MAX_AUTO_RECONNECT_ATTEMPTS,
}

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
        styles={{ root: { maxWidth: 320 } }}
        onConfirm={() => void onLogout()}
      >
        <Button type="text" size="small" danger block icon={<LogoutOutlined />} loading={busy}>
          {t('account.logout')}
        </Button>
      </Popconfirm>
    </div>
  )
}

function captureLabel(
  capture: string | undefined,
  t: (key: 'home.captureHelper' | 'home.captureTun' | 'home.captureDisabled' | 'home.captureRestarting') => string,
): string {
  if (!capture || capture === 'disabled') return t('home.captureDisabled')
  if (capture === 'restarting') return t('home.captureRestarting')
  if (capture.startsWith('helper:')) return `${t('home.captureHelper')} · ${capture.slice(7)}`
  if (capture.startsWith('tun:')) return `${t('home.captureTun')} · ${capture.slice(4)}`
  return capture
}

export default function App({ initialPage = 'home' }: { initialPage?: PageKey } = {}) {
  const [init, setInit] = useState<InitState | null>(null)
  const [status, setStatus] = useState<EngineStatus>(emptyStatus)
  const [reconnect, setReconnect] = useState<ReconnectState>(emptyReconnect)
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS)
  const [identity, setIdentity] = useState<IdentitySummary | null>(null)
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [helper, setHelper] = useState<HelperState>(emptyHelper)
  const [page, setPage] = useState<PageKey>(initialPage)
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
    setReconnect(state.reconnect)
    setSettings(state.settings)
    setIdentity(state.identity)
    setLogs(state.logs)
    setHelper(state.helper)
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
      if (event.event === 'helper.changed') {
        const next = event.data as HelperState
        if (next?.phase) setHelper(next)
        return
      }
      if (event.event === 'reconnect.changed') {
        const next = event.data as ReconnectState
        if (next?.phase) setReconnect(next)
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
      if (event.event === 'log') {
        const entry = event.data as LogEntry
        if (entry?.at) setLogs((prev) => [...prev.slice(-499), entry])
        return
      }
      if (event.event === 'error') {
        const data = event.data as { message?: string }
        if (data?.message) message.error({ content: data.message, key: 'engine-error' })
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
    try {
      await window.teleporter.unlock()
    } catch {
      // The failure is reported through engine error/status events.
    }
    await refreshInit()
  }

  const lock = async () => {
    await window.teleporter.lock()
    await refreshInit()
  }

  const cancel = async () => {
    try {
      await window.teleporter.cancel()
    } catch {
      message.error({ content: t('error.unknown'), key: 'engine-error' })
    }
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
      message.success(t('app.loggedOut'))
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

  const repairHelper = async () => {
    setHelper({ phase: 'starting' })
    const next = await window.teleporter.repairHelper()
    setHelper(next)
    await refreshInit()
    return next
  }

  const reloadLogs = async () => {
    setLogs(await window.teleporter.getLogs())
  }

  const connectionPill =
    reconnect.phase === 'failed'
      ? { label: t('home.failedStatus'), tone: 'bad' as const }
      : reconnect.phase === 'retrying'
        ? { label: t('home.retryStatus'), tone: 'busy' as const }
        : reconnect.phase === 'connecting'
          ? {
              label: reconnect.attempt > 0 ? t('home.retryStatus') : t('state.connecting'),
              tone: 'busy' as const,
            }
          : undefined
  const vipText =
    reconnect.phase === 'failed'
      ? t('home.vipOffline')
      : reconnect.phase === 'connecting' && !status.virtual_ip
        ? t('home.vipPending')
        : status.virtual_ip || t('tray.notConnected')
  const appbarVip = reconnect.phase === 'failed' ? '' : vipText

  let content: ReactNode
  if (loading) {
    content = (
      <div className="boot-screen">
        <Brand />
        <Spin size="large" />
        <span className="kicker">{t('app.loading')}</span>
      </div>
    )
  } else if (!identity || !identity.loggedIn || status.state === 'unauthorized') {
    content = (
      <BindPage
        identity={identity}
        status={status}
        settings={settings}
        encryptionAvailable={init?.encryptionAvailable ?? false}
        secureStorageDegraded={init?.secureStorageDegraded ?? false}
        loggedOut={justLoggedOut}
        defaultDeviceName={init?.defaultDeviceName ?? ''}
        onEnroll={enroll}
        onLogout={logout}
        onLanguageChange={(language) => saveSettings({ language })}
      />
    )
  } else {
    content = (
      <div className="app-shell">
        <header className="appbar">
          <Brand compact />
          <nav className="appbar__nav" aria-label={t('app.navAria')}>
            {NAV.map((item) => (
              <button
                type="button"
                key={item.key}
                className={`appbar__link${page === item.key ? ' is-active' : ''}`}
                onClick={() => setPage(item.key)}
                aria-current={page === item.key ? 'page' : undefined}
                aria-label={t(item.labelKey)}
                title={t(item.labelKey)}
              >
                <span className="appbar__link-icon">{item.icon}</span>
                <span className="appbar__link-label">{t(item.labelKey)}</span>
              </button>
            ))}
          </nav>
          <span className="appbar__spacer" />
          <div className="appbar__status">
            <StatusPill state={status.state} label={connectionPill?.label} tone={connectionPill?.tone} />
            {appbarVip && <span className="mono appbar__vip">{appbarVip}</span>}
          </div>
          <Popconfirm
            title={t('account.logoutTitle')}
            description={t('account.logoutBody')}
            okText={t('account.logout')}
            cancelText={t('account.cancel')}
            placement="bottomRight"
            styles={{ root: { maxWidth: 320 } }}
            onConfirm={() => void logout()}
          >
            <Button
              className="appbar__account"
              type="text"
              icon={<LogoutOutlined />}
              loading={loggingOut}
              aria-label={t('account.logout')}
              title={t('account.logout')}
            />
          </Popconfirm>
        </header>
        <aside className="rail">
          <Brand />
          <div className="rail__status">
            <StatusPill state={status.state} label={connectionPill?.label} tone={connectionPill?.tone} />
            <div className="mono rail__proxy">{vipText}</div>
            {status.state === 'online' && (
              <span className="kicker">{captureLabel(status.capture_state, t)}</span>
            )}
          </div>
          <nav className="rail__nav" aria-label={t('app.navAria')}>
            {NAV.map((item) => (
              <button
                type="button"
                key={item.key}
                className={`nav-link${page === item.key ? ' is-active' : ''}`}
                onClick={() => setPage(item.key)}
                aria-current={page === item.key ? 'page' : undefined}
              >
                <span className="nav-link__icon">{item.icon}</span>
                <span>{t(item.labelKey)}</span>
              </button>
            ))}
          </nav>
          <div className="rail__bottom">
            <RailAccount identity={identity} busy={loggingOut} onLogout={logout} />
            <div className="rail__foot">
              <CloudServerOutlined />
              <span>tporter {init?.version}</span>
            </div>
          </div>
        </aside>
        <main className="main">
          {page === 'home' && (
            <HomePage
              status={status}
              reconnect={reconnect}
              helper={helper}
              traffic={traffic}
              onConnect={unlock}
              onDisconnect={lock}
              onCancel={cancel}
              onRefresh={refresh}
              onViewLogs={() => setPage('logs')}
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
              helper={helper}
              version={init?.version ?? ''}
              platform={init?.platform ?? ''}
              onSave={saveSettings}
              onRepairHelper={repairHelper}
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
