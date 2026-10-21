import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Modal, Segmented, Space, message } from 'antd'
import { SafetyOutlined } from '@ant-design/icons'
import { api } from '../api'
import { apiErrorCode } from '../auth-utils'
import { platformErrorMessage } from '../platform-api'
import type { PlatformStepUpResult } from '../types'

interface Props {
  open: boolean
  onComplete: (ok: boolean) => void
  onMfaRequired: () => void
}

type Mode = 'totp' | 'recovery'

interface Fields {
  code: string
}

// 平台二次验证：仅调用 POST /v1/platform/step-up（不经过 platform 包装，避免递归）。
// 成功后由 PlatformProvider 重试挂起的平台请求。
export default function PlatformStepUpModal({ open, onComplete, onMfaRequired }: Props) {
  const [mode, setMode] = useState<Mode>('totp')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [form] = Form.useForm<Fields>()

  useEffect(() => {
    if (!open) return
    setMode('totp')
    setBusy(false)
    setErr('')
    form.resetFields()
  }, [open, form])

  const submit = async () => {
    const v = await form.validateFields()
    const code = v.code.trim()
    if (!code) return
    setBusy(true)
    setErr('')
    try {
      await api<PlatformStepUpResult>('/v1/platform/step-up', {
        method: 'POST',
        body: JSON.stringify(mode === 'totp' ? { totp: code } : { recovery_code: code }),
      })
      message.success('平台二次验证成功，有效期 15 分钟')
      onComplete(true)
    } catch (e) {
      if (apiErrorCode(e) === 'platform_mfa_required') {
        onMfaRequired()
        onComplete(false)
        return
      }
      setErr(platformErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const cancel = () => {
    if (!busy) onComplete(false)
  }

  return (
    <Modal
      title={
        <Space size={6}>
          <SafetyOutlined />
          <span>平台二次验证</span>
        </Space>
      }
      open={open}
      onCancel={cancel}
      maskClosable={false}
      closable={!busy}
      destroyOnHidden
      width={460}
      footer={
        <Space>
          <Button onClick={cancel} disabled={busy}>
            取消
          </Button>
          <Button type="primary" loading={busy} onClick={() => void submit()}>
            验证
          </Button>
        </Space>
      }
    >
      <Alert
        type="info"
        showIcon
        message="平台管理操作需要二次验证"
        description="使用认证器动态验证码或一次性恢复码验证，通过后 15 分钟内无需重复验证。"
        style={{ marginBottom: 12 }}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Segmented
        block
        value={mode}
        options={[
          { label: '动态验证码', value: 'totp' },
          { label: '恢复码', value: 'recovery' },
        ]}
        onChange={(v) => {
          setMode(v as Mode)
          setErr('')
          form.resetFields()
        }}
      />
      <Form form={form} layout="vertical" requiredMark={false} style={{ marginTop: 12 }}>
        <Form.Item
          label={mode === 'totp' ? '认证器动态验证码（6 位）' : '一次性恢复码'}
          name="code"
          rules={[{ required: true, message: mode === 'totp' ? '请输入动态验证码' : '请输入恢复码' }]}
        >
          <Input
            className="mono"
            autoComplete="one-time-code"
            autoFocus
            maxLength={mode === 'totp' ? 6 : undefined}
            placeholder={mode === 'totp' ? '6 位动态码' : '完整恢复码'}
            onPressEnter={() => void submit()}
          />
        </Form.Item>
      </Form>
      <div className="kicker">
        提示：二次验证失败次数过多会触发临时锁定；如未启用 TOTP，请先在用户菜单 → 双因素认证中启用。
      </div>
    </Modal>
  )
}
