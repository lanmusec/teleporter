import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Form, Input, Spin } from 'antd'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'
import { clearFragment, parseFragmentToken } from '../auth-utils'
import AuthShell from '../components/AuthShell'

interface ResendFields {
  email: string
}

export default function VerifyEmail() {
  const { authed, user, refresh } = useAuth()
  const [token] = useState(() => parseFragmentToken(window.location.hash))
  const [phase, setPhase] = useState<'idle' | 'verifying' | 'ok' | 'error'>(token ? 'idle' : 'error')
  const [err, setErr] = useState(token ? '' : '链接缺少验证令牌')
  const [resendBusy, setResendBusy] = useState(false)
  const [resent, setResent] = useState('')
  const started = useRef(false)
  const [form] = Form.useForm<ResendFields>()

  useEffect(() => {
    if (window.location.hash) clearFragment()
  }, [])

  useEffect(() => {
    if (!token || started.current) return
    started.current = true
    setPhase('verifying')
    api('/v1/auth/verify-email', { method: 'POST', body: JSON.stringify({ token }) })
      .then(() => {
        setPhase('ok')
      })
      .catch((e) => {
        setPhase('error')
        setErr((e as ApiError).message || '验证链接无效或已过期')
      })
  }, [token])

  useEffect(() => {
    // 验证成功时若已登录，刷新 /me 以清除 email_unverified 横幅。
    if (phase === 'ok' && authed) {
      refresh().catch(() => {
        // ignore
      })
    }
  }, [phase, authed, refresh])

  const resend = async (v: ResendFields) => {
    setResendBusy(true)
    setResent('')
    try {
      await api('/v1/auth/verify-email/resend', {
        method: 'POST',
        body: JSON.stringify({ email: v.email }),
      })
      // 恒 202，避免泄露邮箱是否注册。
      setResent('如果该邮箱已注册且未验证，验证邮件已发送，请查收。')
    } catch (e) {
      setResent('')
      setErr((e as ApiError).message)
    } finally {
      setResendBusy(false)
    }
  }

  return (
    <AuthShell subtitle="注册中心管理面 · 邮箱验证" footer={<Link to="/login">返回登录</Link>}>
      {phase === 'verifying' && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 16 }}>
          <Spin size="small" /> <span className="kicker">正在验证邮箱…</span>
        </div>
      )}
      {phase === 'ok' && (
        <Alert
          type="success"
          showIcon
          message="邮箱验证成功"
          description={authed ? '现在可以正常使用控制台。' : '请使用邮箱与密码登录。'}
          style={{ marginBottom: 12 }}
        />
      )}
      {phase === 'error' && err && (
        <Alert type="warning" showIcon message={err} style={{ marginBottom: 12 }} />
      )}

      {phase !== 'ok' && (
        <>
          <div className="kicker" style={{ marginBottom: 8 }}>
            重发验证邮件
          </div>
          {resent && <Alert type="success" showIcon message={resent} style={{ marginBottom: 12 }} />}
          <Form<ResendFields>
            form={form}
            layout="vertical"
            requiredMark={false}
            initialValues={{ email: user?.email ?? '' }}
            onFinish={(v) => void resend(v)}
          >
            <Form.Item
              label="注册邮箱"
              name="email"
              rules={[
                { required: true, message: '请输入邮箱' },
                { type: 'email', message: '邮箱格式不正确' },
              ]}
            >
              <Input autoComplete="email" />
            </Form.Item>
            <Button htmlType="submit" loading={resendBusy} block>
              重发验证邮件
            </Button>
          </Form>
        </>
      )}
    </AuthShell>
  )
}
