import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Alert, Button, Spin, message } from 'antd'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'
import {
  clearFragment,
  clearInviteToken,
  isT2Unavailable,
  loadInviteToken,
  parseFragmentToken,
  saveInviteToken,
} from '../auth-utils'
import AuthShell from '../components/AuthShell'

type Phase = 'idle' | 'accepting' | 'ok' | 't2' | 'error'

const T2_MESSAGE = '邀请功能将在 T2 版本提供（当前后端尚未实现 accept-invite）。'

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
        if (isT2Unavailable(e)) {
          setPhase('t2')
          setErr(T2_MESSAGE)
        } else {
          setPhase('error')
          setErr((e as ApiError).message || '邀请链接无效或已过期')
        }
      })
  }, [token, authed, user, refresh, nav])

  const loginLink = (
    <Button type="primary" onClick={() => nav('/login', { state: { from: { pathname: '/invite' } } })}>
      登录后接受邀请
    </Button>
  )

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
        <>
          <Alert
            type="info"
            showIcon
            message="请先登录"
            description="登录后将自动接受邀请并切换到该团队。"
            style={{ marginBottom: 16 }}
          />
          {loginLink}
        </>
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
      {(phase === 't2' || phase === 'error') && (
        <>
          <Alert
            type={phase === 't2' ? 'info' : 'error'}
            showIcon
            message={phase === 't2' ? '功能尚未开放' : '无法接受邀请'}
            description={err}
            style={{ marginBottom: 16 }}
          />
          <Button onClick={() => nav('/networks')}>返回控制台</Button>
        </>
      )}
    </AuthShell>
  )
}
