import { useState } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Form, Input } from 'antd'
import { ApiError } from '../api'
import { useAuth } from '../auth'
import { loginErrorMessage } from '../auth-utils'
import AuthShell from '../components/AuthShell'
import type { LoginPayload } from '../types'

interface Fields {
  username: string
  password: string
}

export default function Login() {
  const { authed, login } = useAuth()
  const nav = useNavigate()
  const location = useLocation()
  const intendedDest =
    (location.state as { from?: { pathname?: string } } | null)?.from?.pathname ?? '/'

  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  if (authed) return <Navigate to={intendedDest} replace />

  const onFinish = async (v: Fields) => {
    setBusy(true)
    setErr('')
    try {
      const payload: LoginPayload = { username: v.username, password: v.password }
      await login(payload)
      nav(intendedDest, { replace: true })
    } catch (e) {
      const ae = e as ApiError
      setErr(loginErrorMessage(ae.code || ae.message))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthShell subtitle="私有部署 · 登录">
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form<Fields> layout="vertical" requiredMark={false} onFinish={(v) => void onFinish(v)}>
        <Form.Item
          label="用户名"
          name="username"
          rules={[{ required: true, message: '请输入用户名' }]}
        >
          <Input autoComplete="username" autoFocus />
        </Form.Item>
        <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
          <Input.Password autoComplete="current-password" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block loading={busy}>
          登 录
        </Button>
      </Form>
    </AuthShell>
  )
}
