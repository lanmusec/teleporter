import { useCallback, useEffect, useState } from 'react'
import { Spin, message } from 'antd'
import {
  ApiOutlined,
  CloudServerOutlined,
  DashboardOutlined,
  FileTextOutlined,
  LaptopOutlined,
  SettingOutlined,
} from '@ant-design/icons'
import { Brand, StatusPill } from './components'
import { DEFAULT_SETTINGS } from '../../src/shared/defaults'
import type {
  AppSettings,
  EngineEvent,
  EngineStatus,
  EnrollInput,
  IdentitySummary,
  InitState,
  LogEntry,
  SystemProxyState,
} from '../../src/shared/types'
import BindPage from './pages/BindPage'
import HomePage from './pages/HomePage'
import NetworksPage from './pages/NetworksPage'
import DevicePage from './pages/DevicePage'
import SettingsPage from './pages/SettingsPage'
import LogsPage from './pages/LogsPage'

type PageKey = 'home' | 'networks' | 'device' | 'settings' | 'logs'

const NAV: { key: PageKey; label: string; icon: React.ReactNode }[] = [
  { key: 'home', label: '概览', icon: <DashboardOutlined /> },
  { key: 'networks', label: '网络', icon: <CloudServerOutlined /> },
  { key: 'device', label: '设备', icon: <LaptopOutlined /> },
  { key: 'settings', label: '设置', icon: <SettingOutlined /> },
  { key: 'logs', label: '日志', icon: <FileTextOutlined /> },
]

const emptyStatus: EngineStatus = { state: 'locked', traffic_up: 0, traffic_down: 0 }
const emptySystemProxy: SystemProxyState = { desired: false, phase: 'disabled' }

export default function App() {
  const [init, setInit] = useState<InitState | null>(null)
  const [status, setStatus] = useState<EngineStatus>(emptyStatus)
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS)
  const [identity, setIdentity] = useState<IdentitySummary | null>(null)
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [systemProxy, setSystemProxyState] = useState<SystemProxyState>(emptySystemProxy)
  const [page, setPage] = useState<PageKey>('home')
  const [traffic, setTraffic] = useState({ up: 0, down: 0, rateUp: 0, rateDown: 0 })
  const [loading, setLoading] = useState(true)

  const applyInit = useCallback((state: InitState) => {
    setInit(state)
    setStatus(state.status)
    setSettings(state.settings)
    setIdentity(state.identity)
    setLogs(state.logs)
    setSystemProxyState(state.systemProxy ?? emptySystemProxy)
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
        message.error(`初始化失败：${String(err)}`)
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

  const clearIdentity = async () => {
    await window.teleporter.clearIdentity()
    await refreshInit()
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

  const reloadLogs = async () => {
    setLogs(await window.teleporter.getLogs())
  }

  if (loading) {
    return (
      <div className="boot-screen">
        <Brand />
        <Spin size="large" />
        <span className="kicker">正在唤醒本地 engine…</span>
      </div>
    )
  }

  if (!identity || status.state === 'unauthorized') {
    return (
      <BindPage
        identity={identity}
        status={status}
        settings={settings}
        encryptionAvailable={init?.encryptionAvailable ?? false}
        onEnroll={enroll}
        onClearIdentity={clearIdentity}
      />
    )
  }

  return (
    <div className="app-shell">
      <aside className="rail">
        <Brand />
        <div className="rail__status">
          <StatusPill state={status.state} />
          <div className="mono rail__proxy">{status.socks_addr || '127.0.0.1:1080'}</div>
          {status.state === 'online' && status.http_addr && (
            <div className="mono rail__proxy rail__proxy--http">HTTP {status.http_addr}</div>
          )}
          {status.state === 'online' && <span className="kicker">本地 SOCKS5 / HTTP</span>}
        </div>
        <nav className="rail__nav" aria-label="主导航">
          {NAV.map((item) => (
            <button
              type="button"
              key={item.key}
              className={`nav-link${page === item.key ? ' is-active' : ''}`}
              onClick={() => setPage(item.key)}
            >
              <span className="nav-link__icon">{item.icon}</span>
              <span>{item.label}</span>
            </button>
          ))}
        </nav>
        <div className="rail__foot">
          <ApiOutlined />
          <span>tporter {init?.version}</span>
        </div>
      </aside>
      <main className="main">
        {page === 'home' && (
          <HomePage
            status={status}
            systemProxy={systemProxy}
            traffic={traffic}
            onConnect={unlock}
            onDisconnect={lock}
            onRefresh={refresh}
          />
        )}
        {page === 'networks' && <NetworksPage status={status} />}
        {page === 'device' && (
          <DevicePage identity={identity} status={status} onRefresh={refresh} onClearIdentity={clearIdentity} />
        )}
        {page === 'settings' && (
          <SettingsPage
            settings={settings}
            status={status}
            systemProxy={systemProxy}
            version={init?.version ?? ''}
            platform={init?.platform ?? ''}
            onSave={saveSettings}
            onSetSystemProxy={setSystemProxy}
            onUninstallSystemProxy={uninstallSystemProxy}
          />
        )}
        {page === 'logs' && <LogsPage logs={logs} onReload={reloadLogs} />}
      </main>
    </div>
  )
}
