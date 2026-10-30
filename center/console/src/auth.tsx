import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { Link, Navigate, useLocation } from 'react-router-dom'
import { Result, Spin } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, setRestrictionHandler, setUnauthorizedHandler } from './api'
import { isSystemAdmin } from './auth-utils'
import type { AuthResponse, AuthUser, LoginPayload, Restriction } from './types'

interface AuthState {
  authed: boolean | null
  user: AuthUser | null
  restrictions: Restriction[]
  login: (payload: LoginPayload) => Promise<AuthResponse>
  refresh: () => Promise<AuthResponse>
  logout: () => Promise<void>
}

const AuthCtx = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [authed, setAuthed] = useState<boolean | null>(null)
  const [user, setUser] = useState<AuthUser | null>(null)
  const [extraRestrictions, setExtraRestrictions] = useState<Restriction[]>([])

  const applyAuth = useCallback((res: AuthResponse) => {
    setUser(res.user)
  }, [])

  const refresh = useCallback(async () => {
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
    })
    setRestrictionHandler((code) => {
      if (cancelled) return
      setExtraRestrictions((prev) => (prev.includes(code) ? prev : [...prev, code]))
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
        body: JSON.stringify({ username: payload.username, password: payload.password }),
      })
      applyAuth(res)
      setAuthed(true)
      setExtraRestrictions([])
      return res
    },
    [applyAuth],
  )

  const logout = useCallback(async () => {
    try {
      await api('/v1/logout', { method: 'POST' })
    } catch {
      // The session may already be invalid; ignore.
    }
    setAuthed(false)
    setUser(null)
    setExtraRestrictions([])
  }, [])

  const restrictions = useMemo(() => {
    const set = new Set<Restriction>(extraRestrictions)
    if (user?.must_change_password) set.add('password_change_required')
    return Array.from(set)
  }, [extraRestrictions, user])

  const value = useMemo<AuthState>(
    () => ({ authed, user, restrictions, login, refresh, logout }),
    [authed, user, restrictions, login, refresh, logout],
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

export function RequireSystemAdmin({ children }: { children: ReactNode }) {
  const { authed, user } = useAuth()
  const { t } = useTranslation()
  const location = useLocation()
  if (authed === null) return <PageSpinner />
  if (!authed) return <Navigate to="/login" replace state={{ from: location }} />
  if (!isSystemAdmin(user)) {
    return (
      <Result
        status="403"
        title={t('auth.forbiddenTitle')}
        subTitle={t('auth.forbiddenSubtitle')}
        extra={<Link to="/">{t('auth.backOverview')}</Link>}
      />
    )
  }
  return <>{children}</>
}
