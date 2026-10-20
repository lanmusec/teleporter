import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Alert, Button, Spin, message } from 'antd'
import { api } from '../api'
import { useAuth } from '../auth'
import {
  apiErrorCode,
  clearFragment,
  clearInviteToken,
  inviteAcceptErrorMessage,
  loadInviteToken,
  parseFragmentToken,
  saveInviteToken,
} from '../auth-utils'
import AuthShell from '../components/AuthShell'

type Phase = 'idle' | 'accepting' | 'ok' | 'error'

// 令牌不可恢复的错误：清掉本地保存，避免刷新页面反复自动尝试。
const TERMINAL_INVITE_ERRORS = new Set([
  'invalid_token',
  'invalid_invite',
  'invite_invalid',
  'expired',
  'invite_expired',
  'token_expired',
  'exhausted',
  'invite_exhausted',
  'token_exhausted',
  'uses_exhausted',
])

export default function Invite() {
  const { authed, user, refresh } = useAuth()
  const nav = useNavigate()
  const [token] = useState(() => {
    const fromHash = parseFragmentToken(window.location.hash)
    if (fromHash) {
      saveInviteToken(fromHash)
      return fromHash
    }
    return loadInviteToken()
  })
  const [phase, setPhase] = useState<Phase>('idle')
  const [err, setErr] = useState('')
  const started = useRef(false)

  useEffect(() => {
    if (window.location.hash) clearFragment()
  }, [])

  useEffect(() => {
    // 未登录：令牌已存入 sessionStorage，登录/注册后回到本页自动接受。
    if (!token || authed !== false) return
    nav('/login', { replace: true, state: { from: { pathname: '/invite' } } })
  }, [token, authed, nav])

  useEffect(() => {
    if (!token || !authed || !user || user.email_verified === false || started.current) return
    started.current = true
    setPhase('accepting')
    api('/v1/auth/accept-invite', { method: 'POST', body: JSON.stringify({ token }) })
      .then(async () => {
        clearInviteToken()
        setPhase('ok')
        try {
          await refresh()
        } catch {
          // 已加入；刷新失败不阻断跳转
        }
        message.success('已加入团队')
        nav('/networks', { replace: true })
      })
      .catch((e) => {
        if (TERMINAL_INVITE_ERRORS.has(apiErrorCode(e))) clearInviteToken()
        setPhase('error')
        setErr(inviteAcceptErrorMessage(e))
      })
  }, [token, authed, user, refresh, nav])

  return (
    <AuthShell subtitle="注册中心管理面 · 团队邀请" footer={<Link to="/login">返回登录</Link>}>
      {!token && (
        <Alert
          type="error"
          showIcon
          message="缺少邀请令牌"
          description="请重新打开完整邀请链接（令牌位于 # 之后）。"
        />
      )}
      {token && authed === null && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <Spin size="small" /> <span className="kicker">正在确认登录状态…</span>
        </div>
      )}
      {token && authed === false && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <Spin size="small" /> <span className="kicker">邀请令牌已保存，正在前往登录…</span>
        </div>
      )}
      {token && authed && user && user.email_verified === false && (
        <>
          <Alert
            type="warning"
            showIcon
            message="邮箱尚未验证"
            description="请先完成邮箱验证，再重新打开邀请链接接受邀请。"
            style={{ marginBottom: 16 }}
          />
          <Button type="primary" onClick={() => nav('/verify')}>
            前往验证 / 重发邮件
          </Button>
        </>
      )}
      {token && authed && user?.email_verified !== false && (phase === 'idle' || phase === 'accepting') && (
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <Spin size="small" /> <span className="kicker">正在接受邀请…</span>
        </div>
      )}
      {phase === 'ok' && <Alert type="success" showIcon message="已加入团队" />}
      {phase === 'error' && (
        <>
          <Alert
            type="error"
            showIcon
            message="无法接受邀请"
            description={err || '邀请链接无效或已过期'}
            style={{ marginBottom: 16 }}
          />
          <Button onClick={() => nav('/networks')}>返回控制台</Button>
        </>
      )}
    </AuthShell>
  )
}
