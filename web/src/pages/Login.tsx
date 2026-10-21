import { useEffect, useState } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Divider, Form, Input } from 'antd'
import { ApiError } from '../api'
import { useAuth } from '../auth'
import {
  apiErrorCode,
  landingPath,
  loadInviteToken,
  loginErrorMessage,
  oidcErrorMessage,
} from '../auth-utils'
import AuthShell from '../components/AuthShell'
import type { AuthUser, LoginPayload, Team } from '../types'

interface Fields {
  email_or_username: string
  password: string
  totp?: string
  recovery_code?: string
}

export default function Login() {
  const { authed, user, activeTeam, login, methods } = useAuth()
  const nav = useNavigate()
  const location = useLocation()
  // 若存在待接受的邀请令牌（/invite 跳转登录前保存），登录后优先完成邀请。
  const intendedDest =
    (location.state as { from?: { pathname?: string } } | null)?.from?.pathname ??
    (loadInviteToken() ? '/invite' : '/')
  // 平台管理员无可用团队时只能进平台控制台；邀请流程与平台深链保留，
  // 其余（租户路由）一律回平台首页。
  const resolveDest = (u: AuthUser | null, t: Team | null): string => {
    if (landingPath(u, t) !== '/platform') return intendedDest
    if (intendedDest === '/invite' || intendedDest === '/platform' || intendedDest.startsWith('/platform/')) {
      return intendedDest
    }
    return '/platform'
  }
  const dest = resolveDest(user, activeTeam)

  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [oidcError, setOidcError] = useState('')
  const [needTotp, setNeedTotp] = useState(false)
  const [recoveryMode, setRecoveryMode] = useState(false)

  useEffect(() => {
    // OIDC 回调失败时后端重定向到 /login?oidc_error=…：读取一次并立即从地址栏移除，
    // 避免刷新/重渲染反复提示（state 保证本次渲染只显示一次）。
    const params = new URLSearchParams(window.location.search)
    const code = params.get('oidc_error')
    if (!code) return
    setOidcError(oidcErrorMessage(code))
    params.delete('oidc_error')
    const search = params.toString()
    history.replaceState(
      null,
      '',
      window.location.pathname + (search ? `?${search}` : '') + window.location.hash,
    )
  }, [])

  if (authed) return <Navigate to={dest} replace />

  const onFinish = async (v: Fields) => {
    setBusy(true)
    setErr('')
    try {
      const payload: LoginPayload = {
        email_or_username: v.email_or_username,
        password: v.password,
      }
      if (needTotp) {
        if (recoveryMode) {
          if (v.recovery_code) payload.recovery_code = v.recovery_code
        } else if (v.totp) {
          payload.totp = v.totp
        }
      }
      const res = await login(payload)
      nav(resolveDest(res.user, res.active_team), { replace: true })
    } catch (e) {
      const ae = e as ApiError
      const code = apiErrorCode(ae) || (ae.message || '').toLowerCase()
      if (code.includes('totp_required')) {
        setNeedTotp(true)
        setErr('该账号已启用双因素认证，请输入动态验证码或恢复码')
      } else {
        if (code.includes('invalid_totp') || code.includes('invalid_recovery_code')) setNeedTotp(true)
        setErr(loginErrorMessage(ae.code || ae.message))
      }
    } finally {
      setBusy(false)
    }
  }

  const isPrivate = methods?.deployment_mode === 'private'
  const signupEnabled = !isPrivate && methods?.signup_enabled === true
  // 找回入口由 methods 驱动（private 下后端通常为 false）。
  const resetEnabled = methods?.reset_enabled === true
  const oidc = methods?.oidc

  return (
    <AuthShell
      subtitle="注册中心管理面 · 登录"
      footer={
        <>
          {signupEnabled && <Link to="/signup">注册账号</Link>}
          {resetEnabled && <Link to="/reset">忘记密码</Link>}
        </>
      }
    >
      {oidcError && (
        <Alert type="warning" showIcon message={oidcError} style={{ marginBottom: 12 }} />
      )}
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form<Fields>
        layout="vertical"
        requiredMark={false}
        onFinish={(v) => void onFinish(v)}
      >
        <Form.Item
          label="邮箱或用户名"
          name="email_or_username"
          rules={[{ required: true, message: '请输入邮箱或用户名' }]}
        >
          <Input autoComplete="username" autoFocus />
        </Form.Item>
        <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
          <Input.Password autoComplete="current-password" />
        </Form.Item>

        {needTotp &&
          (recoveryMode ? (
            <Form.Item
              label="恢复码"
              name="recovery_code"
              rules={[{ required: true, message: '请输入恢复码' }]}
            >
              <Input className="mono" autoComplete="one-time-code" />
            </Form.Item>
          ) : (
            <Form.Item
              label="动态验证码（TOTP）"
              name="totp"
              rules={[{ required: true, message: '请输入动态验证码' }]}
            >
              <Input className="mono" autoComplete="one-time-code" placeholder="6 位动态码" />
            </Form.Item>
          ))}
        {needTotp && (
          <div style={{ marginTop: -12, marginBottom: 12 }}>
            <Button type="link" size="small" style={{ padding: 0 }} onClick={() => setRecoveryMode((x) => !x)}>
              {recoveryMode ? '改用动态验证码' : '使用恢复码'}
            </Button>
          </div>
        )}

        <Button type="primary" htmlType="submit" block loading={busy}>
          登 录
        </Button>
      </Form>

      {oidc?.enabled && (
        <>
          <Divider plain style={{ margin: '16px 0 12px', fontSize: 12, color: '#667085' }}>
            或
          </Divider>
          <Button
            block
            onClick={() => window.location.assign(oidc.start_url || '/v1/auth/oidc/start')}
          >
            通过 {oidc.label || '企业登录'} 登录
          </Button>
        </>
      )}
    </AuthShell>
  )
}
