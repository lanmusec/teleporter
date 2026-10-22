import { useState } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Form, Input } from 'antd'
import { ApiError } from '../api'
import { useAuth } from '../auth'
import { loginErrorMessage } from '../auth-utils'
import BrandMark from '../components/BrandMark'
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
    <div className="login-shell">
      <section className="login-stage">
        <div className="login-stage__brand">
          <BrandMark size={32} />
          <div>
            <div className="login-stage__word">teleporter</div>
            <div className="login-stage__eyebrow">Private network fabric</div>
          </div>
        </div>

        <div className="login-stage__center">
          <div className="login-stage__portal">
            <BrandMark size={112} />
            <div className="login-stage__path">
              <span>Identity</span>
              <span>Private route</span>
              <span>Audit trail</span>
            </div>
          </div>
          <h1 className="login-stage__title">一条受控通路，连接每一个网络。</h1>
          <p className="login-stage__sub">
            本地认证、单租户控制面。组网、网关与中继在同一处被看见和管理。
          </p>
        </div>

        <div className="login-stage__foot">
          <span>Local auth</span>
          <span>Single tenant</span>
          <span>No external dependency</span>
        </div>
      </section>

      <section className="login-panel">
        <div className="login-card">
          <div className="eyebrow login-card__eyebrow">Control plane access</div>
          <h2 className="login-card__title">登录控制台</h2>
          <p className="login-card__sub">
            使用管理员分配的用户名和密码。首次登录会要求修改初始密码。
          </p>

          {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}

          <Form<Fields> layout="vertical" requiredMark={false} onFinish={(v) => void onFinish(v)}>
            <Form.Item
              label="用户名"
              name="username"
              rules={[{ required: true, message: '请输入用户名' }]}
            >
              <Input autoComplete="username" autoFocus />
            </Form.Item>
            <Form.Item
              label="密码"
              name="password"
              rules={[{ required: true, message: '请输入密码' }]}
            >
              <Input.Password autoComplete="current-password" />
            </Form.Item>
            <Button type="primary" htmlType="submit" block loading={busy}>
              进入控制台
            </Button>
          </Form>

          <div className="login-card__foot">
            私有部署 · 本地密码认证 · 会话保存在 tcenter
          </div>
        </div>
      </section>
    </div>
  )
}
