import { useCallback, useEffect, useState } from 'react'
import { Button, Popconfirm, Spin, message } from 'antd'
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

function RailAccount({
  identity,
  busy,
  onLogout,
}: {
  identity: IdentitySummary
  busy: boolean
  onLogout: () => Promise<void>
}) {
  return (
    <div className="rail__account">
      <div className="rail__account-head">
        <span className="kicker">已登录设备</span>
        <span className="rail__account-name" title={identity.deviceName}>
          {identity.deviceName}
        </span>
      </div>
      <Popconfirm
        title="退出登录？"
        description="将断开代理连接、关闭系统代理，并从本机删除设备密钥与凭据。重新登录需要再次输入账号密码。"
        okText="退出登录"
        cancelText="取消"
        placement="right"
        onConfirm={() => void onLogout()}
      >
        <Button type="text" size="small" danger block icon={<LogoutOutlined />} loading={busy}>
          退出登录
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
  const [page, setPage] = useState<PageKey>('home')
  const [traffic, setTraffic] = useState({ up: 0, down: 0, rateUp: 0, rateDown: 0 })
  const [loading, setLoading] = useState(true)
  const [loggingOut, setLoggingOut] = useState(false)
  const [justLoggedOut, setJustLoggedOut] = useState(false)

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
      if (state.systemProxy.phase === 'error' || state.systemProxy.phase === 'conflict') {
        message.warning(`已退出登录，但系统代理可能未恢复：${state.systemProxy.message ?? state.systemProxy.phase}`)
      } else {
        message.success('已退出登录，请重新登录')
      }
    } catch (err) {
      message.error(`退出登录失败：${(err as Error).message}`)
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
        loggedOut={justLoggedOut}
        systemProxy={systemProxy}
        defaultDeviceName={init?.defaultDeviceName ?? ''}
        onEnroll={enroll}
        onLogout={logout}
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
            systemProxy={systemProxy}
            traffic={traffic}
            onConnect={unlock}
            onDisconnect={lock}
            onRefresh={refresh}
          />
        )}
        {page === 'networks' && <NetworksPage status={status} />}
        {page === 'device' && (
          <DevicePage identity={identity} status={status} onRefresh={refresh} onLogout={logout} />
        )}
        {page === 'settings' && (
          <SettingsPage
            identity={identity}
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
