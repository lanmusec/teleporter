import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Form, Input } from 'antd'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'
import { clearFragment, isT2Unavailable, parseFragmentToken } from '../auth-utils'
import AuthShell from '../components/AuthShell'

interface ForgotFields {
  email: string
}

interface ResetFields {
  password: string
  confirm: string
}

const T2_MESSAGE =
  '密码找回 / 重置将在 T2 版本提供（当前后端尚未实现该端点）。私有部署请联系主管理员重置密码。'

export default function ResetPassword() {
  const { methods } = useAuth()
  const [token] = useState(() => parseFragmentToken(window.location.hash))
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [info, setInfo] = useState('')
  const [t2, setT2] = useState(false)
  const [done, setDone] = useState(false)

  useEffect(() => {
    if (window.location.hash) clearFragment()
  }, [])

  const disabled =
    methods?.deployment_mode === 'private' || methods?.reset_enabled === false

  const forgot = async (v: ForgotFields) => {
    setBusy(true)
    setErr('')
    setInfo('')
    setT2(false)
    try {
      await api('/v1/auth/password/forgot', {
        method: 'POST',
        body: JSON.stringify({ email: v.email }),
      })
      // 恒 202，避免泄露邮箱是否注册。
      setInfo('如果该邮箱已注册，重置邮件已发送，请查收。链接 1 小时内有效。')
    } catch (e) {
      if (isT2Unavailable(e)) setT2(true)
      else setErr((e as ApiError).message)
    } finally {
      setBusy(false)
    }
  }

  const reset = async (v: ResetFields) => {
    setBusy(true)
    setErr('')
    setT2(false)
    try {
      await api('/v1/auth/password/reset', {
        method: 'POST',
        body: JSON.stringify({ token, new_password: v.password }),
      })
      setDone(true)
    } catch (e) {
      if (isT2Unavailable(e)) setT2(true)
      else setErr((e as ApiError).message || '重置链接无效或已过期')
    } finally {
      setBusy(false)
    }
  }

  if (disabled) {
    return (
      <AuthShell subtitle="注册中心管理面 · 重置密码" footer={<Link to="/login">返回登录</Link>}>
        <Alert
          type="info"
          showIcon
          message="当前部署未开放自助找回密码"
          description="私有部署由主管理员重置密码。"
        />
      </AuthShell>
    )
  }

  return (
    <AuthShell subtitle="注册中心管理面 · 重置密码" footer={<Link to="/login">返回登录</Link>}>
      {t2 && <Alert type="info" showIcon message="功能尚未开放" description={T2_MESSAGE} style={{ marginBottom: 12 }} />}
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      {info && <Alert type="success" showIcon message={info} style={{ marginBottom: 12 }} />}

      {done ? (
        <>
          <Alert type="success" showIcon message="密码已重置" description="请使用新密码登录。" style={{ marginBottom: 16 }} />
          <Link to="/login">
            <Button type="primary" block>
              前往登录
            </Button>
          </Link>
        </>
      ) : token ? (
        <>
          <div className="kicker" style={{ marginBottom: 8 }}>
            设置新密码
          </div>
          <Form<ResetFields> layout="vertical" requiredMark={false} onFinish={(v) => void reset(v)}>
            <Form.Item
              label="新密码（至少 8 个字符）"
              name="password"
              rules={[
                { required: true, message: '请输入新密码' },
                { min: 8, message: '至少 8 个字符' },
                { max: 72, message: '不能超过 72 字节' },
              ]}
            >
              <Input.Password autoComplete="new-password" />
            </Form.Item>
            <Form.Item
              label="确认新密码"
              name="confirm"
              dependencies={['password']}
              rules={[
                { required: true, message: '请再次输入新密码' },
                ({ getFieldValue }) => ({
                  validator(_, value) {
                    if (!value || getFieldValue('password') === value) return Promise.resolve()
                    return Promise.reject(new Error('两次输入不一致'))
                  },
                }),
              ]}
            >
              <Input.Password autoComplete="new-password" />
            </Form.Item>
            <Button type="primary" htmlType="submit" block loading={busy}>
              重置密码
            </Button>
          </Form>
        </>
      ) : (
        <>
          <div className="kicker" style={{ marginBottom: 8 }}>
            输入注册邮箱，我们将发送重置链接
          </div>
          <Form<ForgotFields> layout="vertical" requiredMark={false} onFinish={(v) => void forgot(v)}>
            <Form.Item
              label="邮箱"
              name="email"
              rules={[
                { required: true, message: '请输入邮箱' },
                { type: 'email', message: '邮箱格式不正确' },
              ]}
            >
              <Input autoComplete="email" />
            </Form.Item>
            <Button type="primary" htmlType="submit" block loading={busy}>
              发送重置邮件
            </Button>
          </Form>
        </>
      )}
    </AuthShell>
  )
}
