import { useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import { Alert, Button, Card, Form, Input } from 'antd'
import { api } from '../api'
import { useAuth } from '../auth'

interface Fields {
  username: string
  password: string
}

export default function Login() {
  const { authed, login } = useAuth()
  const nav = useNavigate()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  if (authed) return <Navigate to="/" replace />

  const onFinish = async (v: Fields) => {
    setBusy(true)
    setErr('')
    try {
      const res = await api<{ user: string }>('/v1/login', {
        method: 'POST',
        body: JSON.stringify(v),
      })
      login(res.user)
      nav('/', { replace: true })
    } catch (e) {
      const msg = (e as Error).message
      setErr(msg === 'invalid credentials' ? '用户名或密码错误' : msg)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
      <Card style={{ width: 380 }}>
        <div style={{ fontSize: 18, fontWeight: 700 }}>overlink 控制台</div>
        <div className="kicker" style={{ marginBottom: 16 }}>
          注册中心管理面 · 管理员登录
        </div>
        {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
        <Form<Fields>
          layout="vertical"
          requiredMark={false}
          initialValues={{ username: 'admin' }}
          onFinish={(v) => void onFinish(v)}
        >
          <Form.Item label="用户名" name="username" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input autoComplete="username" />
          </Form.Item>
          <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password autoComplete="current-password" />
          </Form.Item>
          <Button type="primary" htmlType="submit" block loading={busy}>
            登 录
          </Button>
        </Form>
        <div className="kicker" style={{ marginTop: 14 }}>
          未配置 admin_password 时认证关闭（http_listen 仅监听 127.0.0.1）。
        </div>
      </Card>
    </div>
  )
}
