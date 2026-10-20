import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Alert, Button, Form, Input, message } from 'antd'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'
import { apiErrorCode, clearFragment, parseFragmentToken } from '../auth-utils'
import AuthShell from '../components/AuthShell'

interface ForgotFields {
  email: string
}

interface ResetFields {
  password: string
  confirm: string
}

export default function ResetPassword() {
  const { methods } = useAuth()
  const nav = useNavigate()
  const [token] = useState(() => parseFragmentToken(window.location.hash))
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [info, setInfo] = useState('')

  useEffect(() => {
    if (window.location.hash) clearFragment()
  }, [])

  // 入口显隐由 methods.reset_enabled 驱动；已持有令牌时仍允许完成重置。
  const disabled = methods !== null && methods.reset_enabled !== true && !token

  const forgot = async (v: ForgotFields) => {
    setBusy(true)
    setErr('')
    setInfo('')
    try {
      await api('/v1/auth/password/forgot', {
        method: 'POST',
        body: JSON.stringify({ email: v.email }),
      })
      // 恒 202，避免泄露邮箱是否注册。
      setInfo('如果该邮箱已注册，重置邮件已发送，请查收。链接 1 小时内有效。')
    } catch (e) {
      setErr((e as ApiError).message)
    } finally {
      setBusy(false)
    }
  }

  const reset = async (v: ResetFields) => {
    setBusy(true)
    setErr('')
    try {
      await api('/v1/auth/password/reset', {
        method: 'POST',
        body: JSON.stringify({ token, new_password: v.password }),
      })
      message.success('密码已重置，请使用新密码登录')
      nav('/login', { replace: true })
    } catch (e) {
      const code = apiErrorCode(e)
      if (code === 'invalid_token' || code === 'expired' || code === 'token_expired') {
        setErr('重置链接无效或已过期，请重新发送重置邮件')
      } else {
        setErr((e as ApiError).message || '重置链接无效或已过期')
      }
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
          description="请联系主管理员重置密码。"
        />
      </AuthShell>
    )
  }

  return (
    <AuthShell subtitle="注册中心管理面 · 重置密码" footer={<Link to="/login">返回登录</Link>}>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      {info && <Alert type="success" showIcon message={info} style={{ marginBottom: 12 }} />}

      {token ? (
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
