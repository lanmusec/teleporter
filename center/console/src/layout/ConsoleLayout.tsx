import { useEffect, useRef, useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Dropdown, Layout, Menu, Space, Tag, message } from 'antd'
import type { MenuProps } from 'antd'
import {
  ApiOutlined,
  AppstoreOutlined,
  ClusterOutlined,
  DashboardOutlined,
  DownOutlined,
  KeyOutlined,
  LinkOutlined,
  LockOutlined,
  LogoutOutlined,
  SafetyOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons'
import { api } from '../api'
import ChangePasswordModal from '../components/ChangePasswordModal'
import TOTPSettingsModal from '../components/TOTPSettingsModal'
import { useAuth } from '../auth'
import { roleLabel } from '../auth-utils'
import type { Healthz } from '../types'
import { APP_VERSION } from '../version'

const { Sider, Content } = Layout

function selectedKey(pathname: string): string {
  if (pathname.startsWith('/networks')) return '/networks'
  if (pathname.startsWith('/tokens')) return '/tokens'
  if (pathname.startsWith('/relays')) return '/relays'
  if (pathname.startsWith('/team')) return '/team'
  if (pathname.startsWith('/api-tokens')) return '/api-tokens'
  return '/'
}

export default function ConsoleLayout() {
  const nav = useNavigate()
  const { pathname } = useLocation()
  const { user, role, teams, activeTeam, methods, restrictions, switchTeam, logout } = useAuth()
  const [health, setHealth] = useState<Healthz | null>(null)
  const [pwdOpen, setPwdOpen] = useState(false)
  const [totpOpen, setTotpOpen] = useState(false)
  const [switching, setSwitching] = useState(false)
  const forcedPwdRef = useRef(false)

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

  const onSwitchTeam = async ({ key }: { key: string }) => {
    const id = Number(key)
    if (!activeTeam || id === activeTeam.id) return
    setSwitching(true)
    try {
      await switchTeam(id)
      // 两个团队可能有同名网络 slug：切换后强制回到组网列表，避免旧 URL 串团队。
      nav('/networks', { replace: true })
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setSwitching(false)
    }
  }

  const mismatch = health !== null && health.version !== APP_VERSION
  const isPrivate = methods?.deployment_mode === 'private'
  const showSwitcher = methods?.deployment_mode === 'saas'

  const navItems = [
    { key: '/', icon: <DashboardOutlined />, label: '概览' },
    { key: '/networks', icon: <ClusterOutlined />, label: '组网' },
    { key: '/tokens', icon: <KeyOutlined />, label: '令牌' },
    { key: '/relays', icon: <ApiOutlined />, label: '中继' },
    ...(activeTeam ? [{ key: '/team', icon: <TeamOutlined />, label: '团队' }] : []),
  ]

  const teamItems = teams.map((t) => ({
    key: String(t.id),
    label: (
      <Space size={6}>
        <span>{t.name}</span>
        <Tag>{t.kind === 'personal' ? '个人' : '团队'}</Tag>
        <span className="kicker">{roleLabel(t.role)}</span>
      </Space>
    ),
    disabled: t.id === activeTeam?.id,
  }))

  // 绑定入口由 methods 驱动；仅已登录且后端启用 OIDC 时展示，不做解绑。
  // 平台管理入口仅 saas 部署的平台管理员可见（private 下 /v1/platform 一律 404）。
  const userMenuItems: MenuProps['items'] = [
    ...(user?.platform_admin && methods?.deployment_mode === 'saas'
      ? [{ key: 'platform', icon: <AppstoreOutlined />, label: '平台管理' }]
      : []),
    { key: 'pwd', icon: <LockOutlined />, label: '修改密码' },
    { key: 'totp', icon: <SafetyOutlined />, label: '双因素认证' },
    { key: 'api-tokens', icon: <KeyOutlined />, label: 'API Token' },
    ...(user && methods?.oidc?.enabled
      ? [{ key: 'oidc-link', icon: <LinkOutlined />, label: '绑定企业账号' }]
      : []),
    { type: 'divider' },
    { key: 'logout', icon: <LogoutOutlined />, label: '退出登录' },
  ]

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider width={208} theme="light" style={{ background: '#fff', borderRight: '1px solid #e4e7ec' }}>
        <div style={{ padding: '18px 22px 14px' }}>
          <div style={{ fontWeight: 700, fontSize: 16, letterSpacing: 0.3 }}>teleporter 控制台</div>
          <div style={{ color: '#667085', fontSize: 11 }}>注册中心管理面</div>
        </div>
        <Menu
          mode="inline"
          selectedKeys={[selectedKey(pathname)]}
          items={navItems}
          onClick={({ key }) => nav(key)}
          style={{ borderInlineEnd: 'none' }}
        />
      </Sider>
      <Layout style={{ background: '#f6f7f9' }}>
        <div style={{ display: 'flex', alignItems: 'center', padding: '14px 28px 0', gap: 12 }}>
          <div style={{ flex: 1 }}>
            {showSwitcher ? (
              <Dropdown
                menu={{ items: teamItems, onClick: (info) => void onSwitchTeam(info) }}
                trigger={['click']}
                disabled={teams.length === 0}
              >
                <Button type="text" size="small" icon={<TeamOutlined />} loading={switching}>
                  {activeTeam?.name ?? '选择团队'}{' '}
                  <span className="kicker" style={{ marginLeft: 4 }}>
                    {roleLabel(role)}
                  </span>{' '}
                  <DownOutlined style={{ fontSize: 10 }} />
                </Button>
              </Dropdown>
            ) : (
              <span className="kicker">
                {isPrivate ? '私有部署' : ''}
                {activeTeam ? ` · ${activeTeam.name}` : ''}
              </span>
            )}
          </div>
          <Space size={8}>
            {role && <Tag>{roleLabel(role)}</Tag>}
            <Dropdown
              menu={{
                items: userMenuItems,
                onClick: ({ key }) => {
                  if (key === 'platform') nav('/platform')
                  if (key === 'pwd') setPwdOpen(true)
                  if (key === 'totp') setTotpOpen(true)
                  if (key === 'api-tokens') nav('/api-tokens')
                  // 经后端发起显式绑定，IdP 回调后由后端重定向回控制台首页。
                  if (key === 'oidc-link') window.location.assign('/v1/auth/oidc/link/start')
                  if (key === 'logout') void doLogout()
                },
              }}
              trigger={['click']}
            >
              <Button type="text" size="small" icon={<UserOutlined />}>
                {user?.username ?? '账户'} <DownOutlined style={{ fontSize: 10 }} />
              </Button>
            </Dropdown>
          </Space>
        </div>
        <Content style={{ padding: '14px 28px 28px', maxWidth: 1180, width: '100%' }}>
          {mismatch && (
            <Alert
              type="warning"
              showIcon
              message={`前端构建版本（${APP_VERSION}）与 tcenter 版本（${health?.version}）不一致`}
              description="请确认 center/console/dist 与 tcenter 是否来自同一版本发布。"
              style={{ marginBottom: 16 }}
            />
          )}
          {restrictions.includes('email_unverified') && (
            <Alert
              type="warning"
              showIcon
              message="邮箱尚未验证"
              description="验证邮箱前，业务操作会被拒绝（403 email_unverified）。请查收验证邮件或重发。"
              action={
                <Button size="small" onClick={() => nav('/verify')}>
                  去验证
                </Button>
              }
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
          <div key={activeTeam?.id ?? 'no-team'}>
            <Outlet />
          </div>
        </Content>
      </Layout>
      <ChangePasswordModal open={pwdOpen} onClose={() => setPwdOpen(false)} />
      <TOTPSettingsModal open={totpOpen} onClose={() => setTotpOpen(false)} />
    </Layout>
  )
}
