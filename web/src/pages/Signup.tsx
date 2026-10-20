import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Form, Input } from 'antd'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'
import AuthShell from '../components/AuthShell'

interface Fields {
  email: string
  username?: string
  password: string
  confirm: string
}

export default function Signup() {
  const { methods } = useAuth()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [done, setDone] = useState(false)

  const disabled =
    methods?.deployment_mode === 'private' || methods?.signup_enabled === false

  const onFinish = async (v: Fields) => {
    setBusy(true)
    setErr('')
    try {
      await api('/v1/auth/signup', {
        method: 'POST',
        body: JSON.stringify({
          email: v.email,
          password: v.password,
          ...(v.username ? { username: v.username } : {}),
        }),
      })
      setDone(true)
    } catch (e) {
      setErr((e as ApiError).message)
    } finally {
      setBusy(false)
    }
  }

  if (disabled) {
    return (
      <AuthShell subtitle="注册中心管理面 · 注册" footer={<Link to="/login">返回登录</Link>}>
        <Alert
          type="info"
          showIcon
          message="当前部署未开放自助注册"
          description="私有部署由主管理员创建账号并设置初始密码。"
        />
      </AuthShell>
    )
  }

  if (done) {
    return (
      <AuthShell subtitle="注册中心管理面 · 注册" footer={<Link to="/login">返回登录</Link>}>
        <Alert
          type="success"
          showIcon
          message="验证邮件已发送"
          description="请查收邮件并点击验证链接完成验证，然后登录。未收到邮件可前往验证页重发。"
          style={{ marginBottom: 16 }}
        />
        <Link to="/verify">
          <Button block>前往验证 / 重发邮件</Button>
        </Link>
      </AuthShell>
    )
  }

  return (
    <AuthShell subtitle="注册中心管理面 · 注册" footer={<Link to="/login">已有账号？登录</Link>}>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form<Fields> layout="vertical" requiredMark={false} onFinish={(v) => void onFinish(v)}>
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
        <Form.Item label="用户名（可选）" name="username" extra="留空时由邮箱自动生成">
          <Input autoComplete="username" />
        </Form.Item>
        <Form.Item
          label="密码（至少 8 个字符）"
          name="password"
          rules={[
            { required: true, message: '请输入密码' },
            { min: 8, message: '至少 8 个字符' },
            { max: 72, message: '不能超过 72 字节' },
          ]}
        >
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          label="确认密码"
          name="confirm"
          dependencies={['password']}
          rules={[
            { required: true, message: '请再次输入密码' },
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
          注 册
        </Button>
      </Form>
    </AuthShell>
  )
}
