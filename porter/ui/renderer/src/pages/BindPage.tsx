import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, message } from 'antd'
import {
  ApiOutlined,
  KeyOutlined,
  LockOutlined,
  LogoutOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons'
import { Brand } from '../components'
import {
  MAX_DEVICE_NAME_CHARS,
  deviceNameError,
  suggestedDeviceName,
} from '../../../src/shared/device-name'
import type {
  AppSettings,
  EnrollInput,
  IdentitySummary,
  EngineStatus,
  SystemProxyState,
} from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary | null
  status: EngineStatus
  settings: AppSettings
  encryptionAvailable: boolean
  loggedOut: boolean
  systemProxy: SystemProxyState
  defaultDeviceName: string
  onEnroll: (input: EnrollInput) => Promise<void>
  onLogout: () => Promise<void>
}

interface Fields {
  center: string
  username: string
  password: string
  deviceName: string
}

export default function BindPage({
  identity,
  status,
  settings,
  encryptionAvailable,
  loggedOut,
  systemProxy,
  defaultDeviceName,
  onEnroll,
  onLogout,
}: Props) {
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [customName, setCustomName] = useState(false)
  const rebind = identity !== null
  const suggested = suggestedDeviceName(identity?.deviceName, defaultDeviceName)
  const proxyWarning =
    systemProxy.phase === 'error' || systemProxy.phase === 'conflict'
      ? systemProxy.message ?? (systemProxy.phase === 'conflict' ? '系统代理存在冲突' : '系统代理恢复失败')
      : ''
  const title = rebind ? '重新绑定设备' : loggedOut ? '重新登录' : '绑定本机设备'
  const subtitle = rebind
    ? '当前凭据不可用或需要更换账号，重新绑定会生成新的设备密钥。'
    : loggedOut
      ? '请输入账号密码重新登录；本次登录会生成本机新的设备身份。'
      : '密码只用于这一次绑定；随后设备以本机密钥认证。'
  const notice = buildNotice({
    encryptionAvailable,
    err,
    lastError: status.last_error,
    loggedOut: loggedOut && !rebind,
    proxyWarning,
  })

  useEffect(() => {
    form.setFieldsValue({
      center: identity?.center ?? settings.center,
      username: '',
      password: '',
      deviceName: suggested,
    })
  }, [form, identity, settings, suggested])

  const toggleCustomName = () => {
    if (customName) form.setFieldValue('deviceName', suggested)
    setCustomName(!customName)
  }

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await onEnroll({
        center: v.center.trim(),
        username: v.username.trim(),
        password: v.password,
        deviceName: v.deviceName.trim(),
      })
      message.success('设备已绑定，代理已启动')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const clear = async () => {
    setBusy(true)
    setErr('')
    try {
      await onLogout()
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-shell">
      <section className="login-frame">
        <aside className="login-brand">
          <div className="login-brand__top">
            <Brand />
            <span className="login-brand__badge">secure v1</span>
          </div>
          <div className="login-brand__intro">
            <div className="eyebrow">Secure access fabric</div>
            <h1>
              把远端网络，
              <br />
              收进一束信号。
            </h1>
            <p>账号只用于首次绑定，设备密钥负责之后每一次连接。</p>
          </div>
          <ol className="login-steps">
            <li>
              <span className="login-steps__no">01</span>
              <div className="login-steps__body">
                <strong>账号绑定</strong>
                <small>密码仅使用一次</small>
              </div>
            </li>
            <li>
              <span className="login-steps__no">02</span>
              <div className="login-steps__body">
                <strong>密钥续签</strong>
                <small>Ed25519 设备凭据</small>
              </div>
            </li>
            <li>
              <span className="login-steps__no">03</span>
              <div className="login-steps__body">
                <strong>代理访问</strong>
                <small>网络 ACL 逐条授权</small>
              </div>
            </li>
          </ol>
          <div className="login-brand__meta">
            <span>
              <ApiOutlined /> SOCKS5 / HTTP
            </span>
            <span>
              <SafetyCertificateOutlined /> Ed25519
            </span>
            <span>
              <LockOutlined /> 127.0.0.1
            </span>
          </div>
          <p className="login-brand__limit">
            v1 仅支持代理感知应用；RDP、SMB、VNC、SSH 等将在 v2 通过端口转发支持。
          </p>
        </aside>

        <section className="login-main">
          <header className="login-head">
            <div>
              <div className="eyebrow">Device enrollment</div>
              <h2>{title}</h2>
              <p>{subtitle}</p>
            </div>
            <span className="login-counter">01 / 01</span>
          </header>

          {notice && (
            <Alert
              className="login-alert"
              type={notice.type}
              showIcon
              message={notice.message}
              description={notice.description}
            />
          )}

          <Form form={form} layout="vertical" requiredMark={false} size="large" className="login-form">
            <Form.Item
              label="中心接入点"
              name="center"
              rules={[{ required: true, message: '请输入 tcenter multiaddr' }]}
              extra="形如 /ip4/203.0.113.20/udp/4001/quic-v1/p2p/12D3Koo…"
            >
              <Input prefix={<ApiOutlined />} placeholder="/ip4/…/udp/4001/quic-v1/p2p/…" className="mono" />
            </Form.Item>
            <div className="form-row">
              <Form.Item label="用户名" name="username" rules={[{ required: true, message: '请输入用户名' }]}>
                <Input autoComplete="username" />
              </Form.Item>
              <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
                <Input.Password prefix={<KeyOutlined />} autoComplete="current-password" />
              </Form.Item>
            </div>
            <Form.Item
              label={
                <span className="device-name-label">
                  设备名
                  <Button type="link" size="small" onClick={toggleCustomName}>
                    {customName ? '使用默认' : '自定义'}
                  </Button>
                </span>
              }
              name="deviceName"
              rules={[
                {
                  validator: (_, value) => {
                    const error = deviceNameError(String(value ?? ''))
                    return error ? Promise.reject(new Error(error)) : Promise.resolve()
                  },
                },
              ]}
              extra={
                rebind
                  ? '重新绑定会沿用当前设备名；也可以自定义。'
                  : '默认使用本机主机名；可在绑定前自定义，绑定后不可在客户端修改。'
              }
            >
              <Input
                className={`device-name-input${customName ? '' : ' is-locked'}`}
                readOnly={!customName}
                maxLength={MAX_DEVICE_NAME_CHARS}
                placeholder={suggested}
              />
            </Form.Item>
            <Button
              type="primary"
              size="large"
              block
              loading={busy}
              disabled={!encryptionAvailable}
              onClick={() => void submit()}
            >
              {rebind ? '重新绑定并连接' : loggedOut ? '登录并连接' : '绑定并连接'}
            </Button>
          </Form>

          {rebind && (
            <div className="login-account">
              <span className="kicker">已绑定：{identity?.deviceName}</span>
              <Popconfirm
                title="退出登录？"
                description="将断开代理连接、关闭系统代理，并从本机删除当前设备密钥与凭据。"
                okText="退出登录"
                cancelText="取消"
                onConfirm={() => void clear()}
              >
                <Button size="small" danger icon={<LogoutOutlined />} loading={busy}>
                  退出登录
                </Button>
              </Popconfirm>
            </div>
          )}

          <p className="login-hint">
            绑定后设备名不可在客户端修改；设备吊销请由中心管理员在控制台操作。
          </p>
        </section>
      </section>
    </div>
  )
}

interface Notice {
  type: 'error' | 'warning' | 'success'
  message: string
  description?: string
}

function buildNotice(input: {
  encryptionAvailable: boolean
  err: string
  lastError?: string
  loggedOut: boolean
  proxyWarning: string
}): Notice | null {
  if (!input.encryptionAvailable) {
    return {
      type: 'error',
      message: '系统安全存储不可用',
      description: '无法通过 safeStorage 保存设备密钥，请确认系统密钥环（Keychain / DPAPI / Secret Service）可用后重试。',
    }
  }
  if (input.err) return { type: 'error', message: input.err }
  if (input.lastError) return { type: 'warning', message: input.lastError }
  if (input.loggedOut) {
    return input.proxyWarning
      ? {
          type: 'warning',
          message: '已退出登录，请检查系统代理',
          description: `本机设备密钥与凭据已清除，但系统代理可能未恢复：${input.proxyWarning}`,
        }
      : {
          type: 'success',
          message: '已退出登录',
          description: '本机设备密钥与凭据已清除，系统代理已关闭。请重新登录。',
        }
  }
  return null
}
