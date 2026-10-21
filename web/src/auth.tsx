import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Button, Result, Spin } from 'antd'
import { api, setRestrictionHandler, setUnauthorizedHandler } from './api'
import type {
  AuthMethods,
  AuthResponse,
  AuthUser,
  LoginPayload,
  Restriction,
  Team,
  TeamRole,
} from './types'

interface AuthState {
  authed: boolean | null
  user: AuthUser | null
  teams: Team[]
  activeTeam: Team | null
  role: TeamRole | null
  methods: AuthMethods | null
  // methods 请求已结束（成功或失败）；平台路由守卫用它避免在 saas 判定前误跳转。
  methodsLoaded: boolean
  restrictions: Restriction[]
  login: (payload: LoginPayload) => Promise<AuthResponse>
  refresh: () => Promise<AuthResponse>
  logout: () => Promise<void>
  switchTeam: (teamId: number) => Promise<void>
}

const AuthCtx = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [authed, setAuthed] = useState<boolean | null>(null)
  const [user, setUser] = useState<AuthUser | null>(null)
  const [teams, setTeams] = useState<Team[]>([])
  const [activeTeam, setActiveTeam] = useState<Team | null>(null)
  const [methods, setMethods] = useState<AuthMethods | null>(null)
  const [methodsLoaded, setMethodsLoaded] = useState(false)
  const [extraRestrictions, setExtraRestrictions] = useState<Restriction[]>([])

  const applyAuth = useCallback((res: AuthResponse) => {
    setUser(res.user)
    const nextActive = res.active_team ?? null
    setActiveTeam(nextActive)
    // login 可能不返回 teams：有 active_team 时降级为单元素列表，否则保留现有列表；
    // 绝不用 null 占位（active_team 为空表示当前无可用团队）。
    if (res.teams) setTeams(res.teams)
    else setTeams((prev) => (nextActive ? [nextActive] : prev))
  }, [])

  const refresh = useCallback(async () => {
    // 启动/切换团队后以 /v1/auth/me 为权威（用户、团队列表、active_team）。
    const me = await api<AuthResponse>('/v1/auth/me')
    applyAuth(me)
    setAuthed(true)
    setExtraRestrictions([])
    return me
  }, [applyAuth])

  useEffect(() => {
    let cancelled = false
    setUnauthorizedHandler(() => {
      if (cancelled) return
      setAuthed(false)
      setUser(null)
      setTeams([])
      setActiveTeam(null)
    })
    setRestrictionHandler((code) => {
      if (cancelled) return
      setExtraRestrictions((prev) => (prev.includes(code) ? prev : [...prev, code]))
    })
    api<AuthMethods>('/v1/auth/methods')
      .then((m) => {
        if (!cancelled) setMethods(m)
      })
      .catch(() => {
        // 失败时按最保守的私有部署展示（隐藏注册/找回/团队切换）。
      })
      .finally(() => {
        if (!cancelled) setMethodsLoaded(true)
      })
    api<AuthResponse>('/v1/auth/me')
      .then((me) => {
        if (cancelled) return
        applyAuth(me)
        setAuthed(true)
      })
      .catch(() => {
        if (!cancelled) setAuthed(false)
      })
    return () => {
      cancelled = true
      setUnauthorizedHandler(null)
      setRestrictionHandler(null)
    }
  }, [applyAuth])

  const login = useCallback(
    async (payload: LoginPayload) => {
      const res = await api<AuthResponse>('/v1/auth/local/login', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      applyAuth(res)
      setAuthed(true)
      setExtraRestrictions([])
      try {
        // login 不含 teams；补一次 me 让团队切换器可用，并用其权威结果作为返回值。
        return await refresh()
      } catch {
        // 登录本身已成功；me 失败时保留 login 返回并等待下一次刷新。
        return res
      }
    },
    [applyAuth, refresh],
  )

  const switchTeam = useCallback(
    async (teamId: number) => {
      const res = await api<AuthResponse>('/v1/auth/switch-team', {
        method: 'POST',
        body: JSON.stringify({ team_id: teamId }),
      })
      applyAuth(res)
      try {
        await refresh()
      } catch {
        // 切换已成功；me 失败时使用 switch-team 返回值。
      }
    },
    [applyAuth, refresh],
  )

  const logout = useCallback(async () => {
    try {
      await api('/v1/logout', { method: 'POST' })
    } catch {
      // 会话可能已失效，忽略
    }
    setAuthed(false)
    setUser(null)
    setTeams([])
    setActiveTeam(null)
    setExtraRestrictions([])
  }, [])

  const restrictions = useMemo(() => {
    const set = new Set<Restriction>(extraRestrictions)
    if (user && user.email_verified === false) set.add('email_unverified')
    if (user?.must_change_password) set.add('password_change_required')
    return Array.from(set)
  }, [extraRestrictions, user])

  const value = useMemo<AuthState>(
    () => ({
      authed,
      user,
      teams,
      activeTeam,
      role: activeTeam?.role ?? null,
      methods,
      methodsLoaded,
      restrictions,
      login,
      refresh,
      logout,
      switchTeam,
    }),
    [authed, user, teams, activeTeam, methods, methodsLoaded, restrictions, login, refresh, logout, switchTeam],
  )

  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthCtx)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}

function PageSpinner() {
  return (
    <div style={{ display: 'flex', justifyContent: 'center', paddingTop: 140 }}>
      <Spin size="large" />
    </div>
  )
}

function NoActiveTeamPage() {
  const { user, logout } = useAuth()
  const nav = useNavigate()
  const [busy, setBusy] = useState(false)
  const doLogout = async () => {
    setBusy(true)
    await logout()
    nav('/login', { replace: true })
  }
  return (
    <Result
      status="warning"
      title="当前账号没有可用的团队"
      subTitle={
        user?.username
          ? `账号 ${user.username} 尚未加入任何可用团队，或所在团队已被停用。请联系团队管理员，或退出后使用其他账号登录。`
          : '当前账号尚未加入任何可用团队，或所在团队已被停用。请联系管理员，或退出后使用其他账号登录。'
      }
      extra={
        <Button loading={busy} onClick={() => void doLogout()}>
          退出登录
        </Button>
      }
    />
  )
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { authed, user, activeTeam, methods, methodsLoaded } = useAuth()
  const location = useLocation()
  if (authed === null) return <PageSpinner />
  if (!authed) return <Navigate to="/login" replace state={{ from: location }} />
  if (!activeTeam) {
    // 平台管理员无可用团队：租户路由一律回平台控制台（平台路由独立守卫）。
    // 仅在确认 saas 部署后跳转，避免与 RequirePlatformAdmin 在 private/未知部署下互跳成环。
    if (user?.platform_admin) {
      if (!methodsLoaded) return <PageSpinner />
      if (methods?.deployment_mode === 'saas') return <Navigate to="/platform" replace />
    }
    return <NoActiveTeamPage />
  }
  return <>{children}</>
}
