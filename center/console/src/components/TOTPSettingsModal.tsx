import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Modal, Space, Typography, message } from 'antd'
import { DownloadOutlined, SafetyOutlined } from '@ant-design/icons'
import { api } from '../api'
import { useAuth } from '../auth'
import { apiErrorCode, recoveryCodesText } from '../auth-utils'
import type { TOTPSetup } from '../types'

interface Props {
  open: boolean
  onClose: () => void
}

interface EnableFields {
  code: string
}

interface DisableFields {
  password: string
  code: string
}

function totpErrorMessage(err: unknown): string {
  const code = apiErrorCode(err)
  switch (code) {
    case 'invalid_totp':
      return '动态验证码不正确'
    case 'invalid_recovery_code':
      return '恢复码不正确'
    case 'invalid_password':
    case 'wrong_password':
    case 'invalid_credentials':
      return '密码不正确'
    case 'totp_already_enabled':
      return '双因素认证已启用，如需重新配置请先关闭'
    case 'totp_not_enabled':
      return '双因素认证尚未启用'
    case 'code_required':
      return '请输入动态验证码或恢复码'
    default:
      return (err as Error)?.message || '操作失败'
  }
}

export default function TOTPSettingsModal({ open, onClose }: Props) {
  const { user, refresh } = useAuth()
  const [enabled, setEnabled] = useState(false)
  const [setup, setSetup] = useState<TOTPSetup | null>(null)
  const [err, setErr] = useState('')
  const [setupBusy, setSetupBusy] = useState(false)
  const [enableBusy, setEnableBusy] = useState(false)
  const [disableBusy, setDisableBusy] = useState(false)
  const [enableForm] = Form.useForm<EnableFields>()
  const [disableForm] = Form.useForm<DisableFields>()

  useEffect(() => {
    if (!open) return
    // 优先使用 /me 的 totp_enabled；字段缺失时保留上次已知状态（setup/enable 会给出权威结果）。
    setEnabled((prev) => (typeof user?.totp_enabled === 'boolean' ? user.totp_enabled : prev))
    setSetup(null)
    setErr('')
    enableForm.resetFields()
    disableForm.resetFields()
    // 仅在打开时同步服务端状态；启用/关闭成功后本地即时更新。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const close = () => {
    setErr('')
    onClose()
  }

  const startSetup = async () => {
    setSetupBusy(true)
    setErr('')
    try {
      const res = await api<TOTPSetup>('/v1/auth/totp/setup', {
        method: 'POST',
        body: JSON.stringify({}),
      })
      setSetup(res)
    } catch (e) {
      if (apiErrorCode(e) === 'totp_already_enabled') setEnabled(true)
      setErr(totpErrorMessage(e))
    } finally {
      setSetupBusy(false)
    }
  }

  const enable = async () => {
    const v = await enableForm.validateFields()
    setEnableBusy(true)
    setErr('')
    try {
      await api('/v1/auth/totp/enable', {
        method: 'POST',
        body: JSON.stringify({ code: v.code.trim() }),
      })
      setEnabled(true)
      setSetup(null)
      message.success('双因素认证已启用')
      try {
        await refresh()
      } catch {
        // 启用已成功；me 刷新失败不阻断。
      }
    } catch (e) {
      setErr(totpErrorMessage(e))
    } finally {
      setEnableBusy(false)
    }
  }

  const disable = async () => {
    const v = await disableForm.validateFields()
    const secondFactor = v.code.trim()
    const isTOTP = /^\d{6}$/.test(secondFactor)
    setDisableBusy(true)
    setErr('')
    try {
      await api('/v1/auth/totp/disable', {
        method: 'POST',
        body: JSON.stringify({
          password: v.password,
          ...(isTOTP ? { code: secondFactor } : { recovery_code: secondFactor }),
        }),
      })
      setEnabled(false)
      message.success('双因素认证已关闭')
      try {
        await refresh()
      } catch {
        // ignore
      }
    } catch (e) {
      if (apiErrorCode(e) === 'totp_not_enabled') setEnabled(false)
      setErr(totpErrorMessage(e))
    } finally {
      setDisableBusy(false)
    }
  }

  const downloadRecoveryCodes = () => {
    if (!setup) return
    const blob = new Blob([recoveryCodesText(setup.recovery_codes, user?.username)], {
      type: 'text/plain;charset=utf-8',
    })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'teleporter-recovery-codes.txt'
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <Modal
      title={
        <Space size={6}>
          <SafetyOutlined />
          <span>双因素认证（TOTP）</span>
        </Space>
      }
      open={open}
      onCancel={close}
      footer={<Button onClick={close}>关闭</Button>}
      width={560}
      destroyOnHidden
    >
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}

      {enabled ? (
        <>
          <Alert
            type="success"
            showIcon
            message="双因素认证已启用"
            description="登录时需要输入认证器中的动态验证码，也可使用一次性恢复码。恢复码仅在启用时显示一次；如已遗失，请关闭后重新设置。"
            style={{ marginBottom: 16 }}
          />
          <p className="kicker" style={{ marginTop: 0 }}>
            关闭双因素认证需要验证当前密码，以及认证器动态验证码或一次性恢复码。
          </p>
          <Form<DisableFields> form={disableForm} layout="vertical" requiredMark={false}>
            <Form.Item label="当前密码" name="password" rules={[{ required: true, message: '请输入当前密码' }]}>
              <Input.Password autoComplete="current-password" />
            </Form.Item>
            <Form.Item
              label="动态验证码或恢复码"
              name="code"
              rules={[{ required: true, message: '请输入动态验证码或恢复码' }]}
            >
              <Input className="mono" autoComplete="one-time-code" placeholder="6 位动态码或完整恢复码" />
            </Form.Item>
            <Button danger loading={disableBusy} onClick={() => void disable()}>
              关闭双因素认证
            </Button>
          </Form>
        </>
      ) : setup ? (
        <>
          <Alert
            type="warning"
            showIcon
            message="恢复码仅显示这一次"
            description="请将密钥添加到认证器，并立即复制/下载 10 个一次性恢复码（每个由 32 字节随机数生成，共 64 个字符）。关闭本窗口后无法再次查看。"
            style={{ marginBottom: 12 }}
          />
          <div style={{ marginBottom: 12 }}>
            <div className="kicker">密钥（手动添加到认证器）</div>
            <Typography.Paragraph className="mono" copyable={{ text: setup.secret }} style={{ marginBottom: 8 }}>
              {setup.secret}
            </Typography.Paragraph>
            <div className="kicker">otpauth URI</div>
            <Typography.Paragraph
              className="mono"
              copyable={{ text: setup.otpauth_url }}
              style={{ marginBottom: 0, wordBreak: 'break-all' }}
            >
              {setup.otpauth_url}
            </Typography.Paragraph>
          </div>
          <div className="kicker" style={{ marginBottom: 4 }}>
            恢复码（每个仅可使用一次，请完整复制）
          </div>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'minmax(0, 1fr)',
              gap: '2px 16px',
              border: '1px solid #e4e7ec',
              borderRadius: 6,
              padding: 10,
              marginBottom: 8,
            }}
          >
            {setup.recovery_codes.map((c) => (
              <span key={c} className="mono" style={{ wordBreak: 'break-all' }}>
                {c}
              </span>
            ))}
          </div>
          <Space style={{ marginBottom: 16 }}>
            <Typography.Text
              className="mono"
              copyable={{ text: recoveryCodesText(setup.recovery_codes, user?.username) }}
            >
              复制全部恢复码
            </Typography.Text>
            <Button size="small" icon={<DownloadOutlined />} onClick={downloadRecoveryCodes}>
              下载
            </Button>
          </Space>
          <Form<EnableFields> form={enableForm} layout="vertical" requiredMark={false}>
            <Form.Item
              label="输入认证器中的 6 位动态验证码以启用"
              name="code"
              rules={[
                { required: true, message: '请输入动态验证码' },
                { len: 6, message: '动态验证码为 6 位' },
              ]}
            >
              <Input className="mono" autoComplete="one-time-code" maxLength={6} />
            </Form.Item>
            <Button type="primary" loading={enableBusy} onClick={() => void enable()}>
              启用双因素认证
            </Button>
          </Form>
        </>
      ) : (
        <>
          <p style={{ marginTop: 0 }}>
            启用后，登录除密码外还需输入认证器（Google Authenticator、1Password 等）生成的动态验证码；
            并会生成 10 个一次性恢复码用于丢失设备时登录。
          </p>
          <Button type="primary" icon={<SafetyOutlined />} loading={setupBusy} onClick={() => void startSetup()}>
            开始设置
          </Button>
        </>
      )}
    </Modal>
  )
}
