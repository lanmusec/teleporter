import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { Spin } from 'antd'
import { api, setUnauthorizedHandler } from './api'

interface AuthState {
  authed: boolean | null
  user: string
  login: (user: string) => void
  logout: () => void
}

const AuthCtx = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [authed, setAuthed] = useState<boolean | null>(null)
  const [user, setUser] = useState('admin')

  useEffect(() => {
    setUnauthorizedHandler(() => setAuthed(false))
    // 启动探活：任一受保护端点即可判定会话（healthz 为豁免端点，无鉴别力）
    api('/v1/networks')
      .then(() => setAuthed(true))
      .catch(() => setAuthed(false))
  }, [])

  const login = (u: string) => {
    setUser(u)
    setAuthed(true)
  }
  const logout = () => setAuthed(false)

  return <AuthCtx.Provider value={{ authed, user, login, logout }}>{children}</AuthCtx.Provider>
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
