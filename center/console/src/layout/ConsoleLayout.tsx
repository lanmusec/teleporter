import { useEffect, useRef, useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Dropdown, Layout, Menu, Space, Tag } from 'antd'
import type { MenuProps } from 'antd'
import {
  ApiOutlined,
  AuditOutlined,
  ClusterOutlined,
  DashboardOutlined,
  DownOutlined,
  KeyOutlined,
  LockOutlined,
  LogoutOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons'
import { api } from '../api'
import ChangePasswordModal from '../components/ChangePasswordModal'
import { useAuth } from '../auth'
import { isSystemAdmin, roleLabel } from '../auth-utils'
import type { Healthz } from '../types'
import { APP_VERSION } from '../version'

const { Sider, Content } = Layout

function selectedKey(pathname: string): string {
  if (pathname.startsWith('/networks')) return '/networks'
  if (pathname.startsWith('/tokens')) return '/tokens'
  if (pathname.startsWith('/relays')) return '/relays'
  if (pathname.startsWith('/users')) return '/users'
  if (pathname.startsWith('/audit')) return '/audit'
  return '/'
}

export default function ConsoleLayout() {
  const nav = useNavigate()
  const { pathname } = useLocation()
  const { user, restrictions, logout } = useAuth()
  const [health, setHealth] = useState<Healthz | null>(null)
  const [pwdOpen, setPwdOpen] = useState(false)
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

  const navItems: MenuProps['items'] = [
    { key: '/', icon: <DashboardOutlined />, label: '概览' },
    { key: '/networks', icon: <ClusterOutlined />, label: '组网' },
    { key: '/tokens', icon: <KeyOutlined />, label: '令牌' },
    { key: '/relays', icon: <ApiOutlined />, label: '中继' },
    ...(admin
      ? [
          { key: '/users', icon: <TeamOutlined />, label: '用户' },
          { key: '/audit', icon: <AuditOutlined />, label: '审计' },
        ]
      : []),
  ]

  const userMenuItems: MenuProps['items'] = [
    { key: 'pwd', icon: <LockOutlined />, label: '修改密码' },
    { type: 'divider' },
    { key: 'logout', icon: <LogoutOutlined />, label: '退出登录' },
  ]

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider width={208} theme="light" style={{ background: '#fff', borderRight: '1px solid #e4e7ec' }}>
        <div style={{ padding: '18px 22px 14px' }}>
          <div style={{ fontWeight: 700, fontSize: 16, letterSpacing: 0.3 }}>teleporter 控制台</div>
          <div style={{ color: '#667085', fontSize: 11 }}>私有部署 · 控制面</div>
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
            <span className="kicker">单租户私有部署</span>
          </div>
          <Space size={8}>
            {user && <Tag>{roleLabel(user.role)}</Tag>}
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
        </Content>
      </Layout>
      <ChangePasswordModal open={pwdOpen} onClose={() => setPwdOpen(false)} />
    </Layout>
  )
}
