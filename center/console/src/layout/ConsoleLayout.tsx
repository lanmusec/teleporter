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
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import BrandMark from '../components/BrandMark'
import ChangePasswordModal from '../components/ChangePasswordModal'
import LocaleSwitch from '../components/LocaleSwitch'
import { useAuth } from '../auth'
import { isSystemAdmin, roleKey } from '../auth-utils'
import { translate } from '../i18n'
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
  const { t } = useTranslation()
  return (
    <nav className="rail__nav" aria-label={t('nav.main')}>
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
  const { t } = useTranslation()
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
    { key: '/', icon: <DashboardOutlined />, label: t('nav.overview') },
    { key: '/networks', icon: <ClusterOutlined />, label: t('nav.networks') },
    { key: '/tokens', icon: <KeyOutlined />, label: t('nav.tokens') },
    { key: '/relays', icon: <ApiOutlined />, label: t('nav.relays') },
    ...(admin
      ? [
          { key: '/devices', icon: <DesktopOutlined />, label: t('nav.devices') },
          { key: '/users', icon: <TeamOutlined />, label: t('nav.users') },
          { key: '/audit', icon: <AuditOutlined />, label: t('nav.audit') },
        ]
      : []),
  ]

  const go = (key: string) => {
    setMenuOpen(false)
    nav(key)
  }

  const userMenuItems: MenuProps['items'] = [
    { key: 'pwd', icon: <LockOutlined />, label: t('nav.changePassword') },
    { type: 'divider' },
    { key: 'logout', icon: <LogoutOutlined />, label: t('nav.logout') },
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
        {user?.username ?? t('nav.account')} <DownOutlined style={{ fontSize: 10 }} />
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

  const railStatus = (
    <>
      <div className="rail__status">
        <span className={`status-dot${health ? ' is-ok' : ' is-warn'}`} />
        <strong>{health ? t('nav.controlOnline') : t('nav.controlOffline')}</strong>
      </div>
      <div className="rail__version">
        {health
          ? `revision ${health.revision} · ${health.version}`
          : t('nav.controlOffline')}
      </div>
    </>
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

        <div className="rail__footer">{railStatus}</div>
      </aside>

      <div className="workspace-wrap">
        <div className="mobile-bar">
          <button
            type="button"
            className="nav-link"
            style={{ padding: 8, width: 38, justifyContent: 'center' }}
            onClick={() => setMenuOpen(true)}
            aria-label={t('nav.openMenu')}
          >
            <MenuOutlined />
          </button>
          <div className="mobile-bar__brand">
            <BrandMark size={26} />
            <span className="rail__wordmark">teleporter</span>
          </div>
          <span className="mobile-bar__spacer" />
          <LocaleSwitch />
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
            <LocaleSwitch />
            {user && <span className="role-chip">{translate(roleKey(user.role))}</span>}
            {userMenu}
          </div>
        </header>

        <main className="workspace">
          {mismatch && (
            <Alert
              type="warning"
              showIcon
              message={t('nav.versionMismatchTitle', {
                app: APP_VERSION,
                center: health?.version,
              })}
              description={t('nav.versionMismatchDesc')}
              style={{ marginBottom: 16 }}
            />
          )}
          {restrictions.includes('password_change_required') && (
            <Alert
              type="warning"
              showIcon
              message={t('nav.passwordRequiredTitle')}
              description={t('nav.passwordRequiredDesc')}
              action={
                <Button size="small" onClick={() => setPwdOpen(true)}>
                  {t('nav.changePassword')}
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
          <div className="rail__footer">{railStatus}</div>
        </div>
      </Drawer>

      <ChangePasswordModal open={pwdOpen} onClose={() => setPwdOpen(false)} />
    </div>
  )
}
