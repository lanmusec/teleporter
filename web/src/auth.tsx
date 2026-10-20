import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { Spin } from 'antd'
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
  const [extraRestrictions, setExtraRestrictions] = useState<Restriction[]>([])

  const applyAuth = useCallback((res: AuthResponse) => {
    setUser(res.user)
    setActiveTeam(res.active_team)
    if (res.teams) setTeams(res.teams)
    else setTeams((prev) => (prev.length ? prev : [res.active_team]))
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
        // login 不含 teams；补一次 me 让团队切换器可用。
        await refresh()
      } catch {
        // 登录本身已成功；me 失败时保留 login 返回并等待下一次刷新。
      }
      return res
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
      restrictions,
      login,
      refresh,
      logout,
      switchTeam,
    }),
    [authed, user, teams, activeTeam, methods, restrictions, login, refresh, logout, switchTeam],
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

export function RequireAuth({ children }: { children: ReactNode }) {
  const { authed } = useAuth()
  const location = useLocation()
  if (authed === null) return <PageSpinner />
  if (!authed) return <Navigate to="/login" replace state={{ from: location }} />
  return <>{children}</>
}
