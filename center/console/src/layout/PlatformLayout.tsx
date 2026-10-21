import { useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Dropdown, Layout, Menu, Space, Tag } from 'antd'
import {
  ApiOutlined,
  AuditOutlined,
  DashboardOutlined,
  DownOutlined,
  HomeOutlined,
  LogoutOutlined,
  SafetyOutlined,
  TeamOutlined,
  UserOutlined,
} from '@ant-design/icons'
import { useAuth } from '../auth'
import TOTPSettingsModal from '../components/TOTPSettingsModal'
import { usePlatform } from '../platform'

const { Sider, Content } = Layout

function selectedKey(pathname: string): string {
  if (pathname.startsWith('/platform/users')) return '/platform/users'
  if (pathname.startsWith('/platform/teams')) return '/platform/teams'
  if (pathname.startsWith('/platform/relays')) return '/platform/relays'
  if (pathname.startsWith('/platform/admins')) return '/platform/admins'
  if (pathname.startsWith('/platform/audit')) return '/platform/audit'
  return '/platform'
}

export default function PlatformLayout() {
  const nav = useNavigate()
  const { pathname } = useLocation()
  const { user, activeTeam, logout } = useAuth()
  const { mfaRequired, retryNonce, retry } = usePlatform()
  const [totpOpen, setTotpOpen] = useState(false)

  const doLogout = async () => {
    await logout()
    nav('/login', { replace: true })
  }

  const navItems = [
    { key: '/platform', icon: <DashboardOutlined />, label: '平台概览' },
    { key: '/platform/users', icon: <UserOutlined />, label: '用户' },
    { key: '/platform/teams', icon: <TeamOutlined />, label: '团队' },
    { key: '/platform/relays', icon: <ApiOutlined />, label: '中继配置' },
    { key: '/platform/admins', icon: <SafetyOutlined />, label: '平台管理员' },
    { key: '/platform/audit', icon: <AuditOutlined />, label: '平台审计' },
  ]

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider width={208} theme="light" style={{ background: '#fff', borderRight: '1px solid #e4e7ec' }}>
        <div style={{ padding: '18px 22px 14px' }}>
          <div style={{ fontWeight: 700, fontSize: 16, letterSpacing: 0.3 }}>teleporter 平台运营</div>
          <div style={{ color: '#667085', fontSize: 11 }}>SaaS 运营控制台</div>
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
            <Space size={8}>
              <Tag color="purple">平台运营</Tag>
              <span className="kicker">平台权限与租户角色相互独立 · 操作需 TOTP 二次验证</span>
            </Space>
          </div>
          <Space size={8}>
            <Tag color="geekblue">SaaS</Tag>
            <Dropdown
              menu={{
                items: [
                  // 无可用团队时没有租户控制台可返回（会被 RequireAuth 转回平台），不展示入口。
                  ...(activeTeam
                    ? [{ key: 'console', icon: <HomeOutlined />, label: '返回控制台' }]
                    : []),
                  { key: 'totp', icon: <SafetyOutlined />, label: '双因素认证' },
                  { type: 'divider' as const },
                  { key: 'logout', icon: <LogoutOutlined />, label: '退出登录' },
                ],
                onClick: ({ key }) => {
                  if (key === 'console') nav('/')
                  if (key === 'totp') setTotpOpen(true)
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
        <Content style={{ padding: '14px 28px 28px', maxWidth: 1280, width: '100%' }}>
          {mfaRequired && (
            <Alert
              type="error"
              showIcon
              message="平台管理需要双因素认证"
              description="当前账号尚未启用 TOTP，所有平台接口返回 403 platform_mfa_required。请启用双因素认证后重新验证。"
              action={
                <Space>
                  <Button size="small" onClick={() => setTotpOpen(true)}>
                    启用双因素认证
                  </Button>
                  <Button size="small" type="primary" onClick={retry}>
                    重新验证
                  </Button>
                </Space>
              }
              style={{ marginBottom: 16 }}
            />
          )}
          <div key={retryNonce}>
            <Outlet />
          </div>
        </Content>
      </Layout>
      <TOTPSettingsModal
        open={totpOpen}
        onClose={() => {
          setTotpOpen(false)
          // 启用/关闭 TOTP 后重新发起平台请求：未 step-up 会再次弹窗，未启用则回到 MFA 指引。
          if (mfaRequired) retry()
        }}
      />
    </Layout>
  )
}
