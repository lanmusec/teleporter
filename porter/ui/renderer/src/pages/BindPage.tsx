import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, Tag, Typography, message } from 'antd'
import {
  ApiOutlined,
  KeyOutlined,
  LockOutlined,
  LogoutOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons'
import { Brand, SignalArt } from '../components'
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
    <div className="bind-shell">
      <section className="bind-copy">
        <Brand />
        <div className="bind-copy__body">
          <div className="eyebrow">Device enrollment / v1</div>
          <h1>
            把远端网络，
            <br />
            收进一束信号。
          </h1>
          <p>
            首次用账号密码绑定本机设备；之后由设备密钥续签，密码不再保存。
            网络成员自动获得代理访问，目标仍由网络 ACL 逐条授权。
          </p>
          <div className="bind-tags">
            <Tag icon={<ApiOutlined />}>SOCKS5 TCP + UDP</Tag>
            <Tag icon={<SafetyCertificateOutlined />}>Ed25519 设备凭据</Tag>
            <Tag icon={<LockOutlined />}>本地 127.0.0.1</Tag>
          </div>
        </div>
        <SignalArt />
        <div className="bind-limit">
          v1 仅支持能配置 SOCKS5 / 系统代理的应用；RDP、SMB、VNC、SSH
          等非代理感知应用将在 v2 通过端口转发支持。
        </div>
      </section>

      <section className="bind-card">
        <div className="bind-card__head">
          <span className="step-chip">01</span>
          <div>
            <h2>{rebind ? '重新绑定设备' : loggedOut ? '重新登录' : '绑定本机设备'}</h2>
            <p className="kicker">
              {rebind
                ? '当前凭据不可用或需要更换账号。重新绑定会生成新的设备密钥。'
                : loggedOut
                  ? '请输入账号密码重新登录；本次登录会为本机生成新的设备身份。'
                  : '密码只用于这一次绑定；随后设备以本机密钥认证。'}
            </p>
          </div>
        </div>
        {!encryptionAvailable && (
          <Alert
            type="error"
            showIcon
            message="系统安全存储不可用"
            description="无法通过 safeStorage 保存设备密钥。请确认系统密钥环（Keychain / DPAPI / Secret Service）可用后重试。"
            style={{ marginBottom: 16 }}
          />
        )}
        {loggedOut && !rebind && (
          <Alert
            type={proxyWarning ? 'warning' : 'success'}
            showIcon
            message={proxyWarning ? '已退出登录，请检查系统代理' : '已退出登录'}
            description={
              proxyWarning
                ? `本机设备密钥与凭据已清除，但系统代理可能未恢复：${proxyWarning}`
                : '本机设备密钥与凭据已清除，系统代理已关闭。请重新登录，登录后会生成新的设备身份。'
            }
            style={{ marginBottom: 16 }}
          />
        )}
        {status.last_error && (
          <Alert type="warning" showIcon message={status.last_error} style={{ marginBottom: 16 }} />
        )}
        {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
        <Form form={form} layout="vertical" requiredMark={false} size="large">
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
            extra="默认使用本机主机名；可在绑定前自定义，绑定后不可在客户端修改。"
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
          <div className="bind-card__foot">
            <Typography.Text type="secondary">已绑定设备：{identity?.deviceName}</Typography.Text>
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
        <p className="kicker bind-card__note">
          中心管理员可在控制台“设备”页吊销该设备；吊销后本机需要重新绑定。
        </p>
      </section>
    </div>
  )
}
