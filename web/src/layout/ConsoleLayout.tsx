import { useEffect, useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Badge, Button, Layout, Menu, Space } from 'antd'
import { ApiOutlined, ClusterOutlined, DashboardOutlined, KeyOutlined } from '@ant-design/icons'
import { api } from '../api'
import ChangePasswordModal from '../components/ChangePasswordModal'
import { useAuth } from '../auth'
import type { Healthz } from '../types'
import { APP_VERSION } from '../version'

const { Sider, Content } = Layout

const navItems = [
  { key: '/', icon: <DashboardOutlined />, label: '概览' },
  { key: '/networks', icon: <ClusterOutlined />, label: '组网' },
  { key: '/tokens', icon: <KeyOutlined />, label: '令牌' },
  { key: '/relays', icon: <ApiOutlined />, label: '中继' },
]

function selectedKey(pathname: string): string {
  if (pathname.startsWith('/networks')) return '/networks'
  if (pathname.startsWith('/tokens')) return '/tokens'
  if (pathname.startsWith('/relays')) return '/relays'
  return '/'
}

export default function ConsoleLayout() {
  const nav = useNavigate()
  const { pathname } = useLocation()
  const { user, logout } = useAuth()
  const [health, setHealth] = useState<Healthz | null>(null)
  const [pwdOpen, setPwdOpen] = useState(false)

  useEffect(() => {
    api<Healthz>('/v1/healthz')
      .then(setHealth)
      .catch(() => setHealth(null))
  }, [])

  const doLogout = async () => {
    try {
      await api('/v1/logout', { method: 'POST' })
    } catch {
      // 会话可能已失效，忽略
    }
    logout()
    nav('/login', { replace: true })
  }

  const mismatch = health !== null && health.version !== APP_VERSION

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider width={208} theme="light" style={{ background: '#fff', borderRight: '1px solid #e4e7ec' }}>
        <div style={{ padding: '18px 22px 14px' }}>
          <div style={{ fontWeight: 700, fontSize: 16, letterSpacing: 0.3 }}>overlink 控制台</div>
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
        <div style={{ display: 'flex', alignItems: 'center', padding: '14px 28px 0' }}>
          <div style={{ flex: 1 }} />
          <Space size={10}>
            <Badge status="processing" />
            <span className="kicker">管理员 {user}</span>
            <Button type="link" size="small" onClick={() => setPwdOpen(true)}>
              修改密码
            </Button>
            <Button type="link" size="small" onClick={() => void doLogout()}>
              退出
            </Button>
          </Space>
        </div>
        <Content style={{ padding: '14px 28px 28px', maxWidth: 1180, width: '100%' }}>
          {mismatch && (
            <Alert
              type="warning"
              showIcon
              message={`前端构建版本（${APP_VERSION}）与 olreg 版本（${health?.version}）不一致`}
              description="请确认 web/dist 与 olreg 是否来自同一版本发布。"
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
