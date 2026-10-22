import { useEffect, useRef, useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Drawer, Dropdown } from 'antd'
import type { MenuProps } from 'antd'
import {
  ApiOutlined,
  AuditOutlined,
  ClusterOutlined,
  DashboardOutlined,
  DesktopOutlined,
  DownOutlined,
  KeyOutlined,
  LockOutlined,
  LogoutOutlined,
  MenuOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons'
import { api } from '../api'
import BrandMark from '../components/BrandMark'
import ChangePasswordModal from '../components/ChangePasswordModal'
import { useAuth } from '../auth'
import { isSystemAdmin, roleLabel } from '../auth-utils'
import type { Healthz } from '../types'
import { APP_VERSION } from '../version'

function selectedKey(pathname: string): string {
  if (pathname.startsWith('/networks')) return '/networks'
  if (pathname.startsWith('/tokens')) return '/tokens'
  if (pathname.startsWith('/relays')) return '/relays'
  if (pathname.startsWith('/devices')) return '/devices'
  if (pathname.startsWith('/users')) return '/users'
  if (pathname.startsWith('/audit')) return '/audit'
  return '/'
}

interface NavItem {
  key: string
  label: string
  icon: React.ReactNode
}

function NavContent({
  items,
  active,
  onNavigate,
}: {
  items: NavItem[]
  active: string
  onNavigate: (key: string) => void
}) {
  return (
    <nav className="rail__nav" aria-label="主导航">
      {items.map((item) => (
        <button
          key={item.key}
          type="button"
          className={`nav-link${active === item.key ? ' is-active' : ''}`}
          onClick={() => onNavigate(item.key)}
          aria-current={active === item.key ? 'page' : undefined}
        >
          <span className="nav-link__icon" aria-hidden="true">
            {item.icon}
          </span>
          <span>{item.label}</span>
        </button>
      ))}
    </nav>
  )
}

export default function ConsoleLayout() {
  const nav = useNavigate()
  const { pathname } = useLocation()
  const { user, restrictions, logout } = useAuth()
  const [health, setHealth] = useState<Healthz | null>(null)
  const [pwdOpen, setPwdOpen] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  const forcedPwdRef = useRef(false)
  const admin = isSystemAdmin(user)

  useEffect(() => {
    api<Healthz>('/v1/healthz')
      .then(setHealth)
      .catch(() => setHealth(null))
  }, [])

  useEffect(() => {
    // must_change_password：首次进入控制台强制弹出改密（后端仍然强制）。
    if (user?.must_change_password && !forcedPwdRef.current) {
      forcedPwdRef.current = true
      setPwdOpen(true)
    }
  }, [user?.must_change_password])

  const doLogout = async () => {
    await logout()
    nav('/login', { replace: true })
  }

  const mismatch = health !== null && health.version !== APP_VERSION
  const active = selectedKey(pathname)

  const navItems: NavItem[] = [
    { key: '/', icon: <DashboardOutlined />, label: '概览' },
    { key: '/networks', icon: <ClusterOutlined />, label: '组网' },
    { key: '/tokens', icon: <KeyOutlined />, label: '令牌' },
    { key: '/relays', icon: <ApiOutlined />, label: '中继' },
    ...(admin
      ? [
          { key: '/devices', icon: <DesktopOutlined />, label: '设备' },
          { key: '/users', icon: <TeamOutlined />, label: '用户' },
          { key: '/audit', icon: <AuditOutlined />, label: '审计' },
        ]
      : []),
  ]

  const go = (key: string) => {
    setMenuOpen(false)
    nav(key)
  }

  const userMenuItems: MenuProps['items'] = [
    { key: 'pwd', icon: <LockOutlined />, label: '修改密码' },
    { type: 'divider' },
    { key: 'logout', icon: <LogoutOutlined />, label: '退出登录' },
  ]

  const userMenu = (
    <Dropdown
      menu={{
        items: userMenuItems,
        onClick: ({ key }) => {
          if (key === 'pwd') setPwdOpen(true)
          if (key === 'logout') void doLogout()
        },
      }}
      trigger={['click']}
    >
      <Button type="text" className="user-trigger" icon={<UserOutlined />}>
        {user?.username ?? '账户'} <DownOutlined style={{ fontSize: 10 }} />
      </Button>
    </Dropdown>
  )

  const status = health ? (
    <span className="status-pill is-ok">
      <span className="status-pill__dot" />
      online
    </span>
  ) : (
    <span className="status-pill is-warn">
      <span className="status-pill__dot" />
      unreachable
    </span>
  )

  return (
    <div className="shell">
      <aside className="rail">
        <div className="rail__brand">
          <BrandMark size={34} />
          <div>
            <div className="rail__wordmark">teleporter</div>
            <div className="rail__meta">Private network fabric</div>
          </div>
        </div>

        <NavContent items={navItems} active={active} onNavigate={go} />

        <div className="rail__footer">
          <div className="rail__status">
            <span className={`status-dot${health ? ' is-ok' : ' is-warn'}`} />
            <strong>{health ? '控制面在线' : '控制面不可达'}</strong>
          </div>
          <div className="rail__version">
            {health ? `revision ${health.revision} · ${health.version}` : 'tcenter unreachable'}
          </div>
        </div>
      </aside>

      <div className="workspace-wrap">
        <div className="mobile-bar">
          <button
            type="button"
            className="nav-link"
            style={{ padding: 8, width: 38, justifyContent: 'center' }}
            onClick={() => setMenuOpen(true)}
            aria-label="打开导航"
          >
            <MenuOutlined />
          </button>
          <div className="mobile-bar__brand">
            <BrandMark size={26} />
            <span className="rail__wordmark">teleporter</span>
          </div>
          <span className="mobile-bar__spacer" />
          {userMenu}
        </div>

        <header className="topbar">
          <div className="topbar__context">
            <span className="eyebrow">Control plane</span>
            <span className="topbar__divider" />
            <span className="topbar__peer">
              {health?.peer_id ? `peer ${health.peer_id}` : 'peer —'}
            </span>
            {status}
          </div>
          <div className="topbar__right">
            {user && <span className="role-chip">{roleLabel(user.role)}</span>}
            {userMenu}
          </div>
        </header>

        <main className="workspace">
          {mismatch && (
            <Alert
              type="warning"
              showIcon
              message={`前端构建版本（${APP_VERSION}）与 tcenter 版本（${health?.version}）不一致`}
              description="请确认 center/console/dist 与 tcenter 是否来自同一版本发布。"
              style={{ marginBottom: 16 }}
            />
          )}
          {restrictions.includes('password_change_required') && (
            <Alert
              type="warning"
              showIcon
              message="需要修改初始密码"
              description="修改密码前，业务操作会被拒绝（403 password_change_required）。"
              action={
                <Button size="small" onClick={() => setPwdOpen(true)}>
                  修改密码
                </Button>
              }
              style={{ marginBottom: 16 }}
            />
          )}
          <Outlet />
        </main>
      </div>

      <Drawer
        open={menuOpen}
        onClose={() => setMenuOpen(false)}
        placement="left"
        width={280}
        title={
          <div className="rail__brand" style={{ padding: 0 }}>
            <BrandMark size={28} />
            <div>
              <div className="rail__wordmark">teleporter</div>
              <div className="rail__meta">Private network fabric</div>
            </div>
          </div>
        }
      >
        <div className="mobile-nav">
          <NavContent items={navItems} active={active} onNavigate={go} />
          <div className="rail__footer">
            <div className="rail__status">
              <span className={`status-dot${health ? ' is-ok' : ' is-warn'}`} />
              <strong>{health ? '控制面在线' : '控制面不可达'}</strong>
            </div>
            <div className="rail__version">
              {health ? `revision ${health.revision} · ${health.version}` : 'tcenter unreachable'}
            </div>
          </div>
        </div>
      </Drawer>

      <ChangePasswordModal open={pwdOpen} onClose={() => setPwdOpen(false)} />
    </div>
  )
}
