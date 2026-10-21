import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { Spin } from 'antd'
import { api } from './api'
import { useAuth } from './auth'
import PlatformStepUpModal from './components/PlatformStepUpModal'
import { callWithStepUp } from './platform-api'

interface PlatformContextValue {
  // 平台 API：自动处理 403 step_up_required（弹窗后重试一次）与 platform_mfa_required。
  platformApi: <T>(path: string, init?: RequestInit) => Promise<T>
  // 复用同一 step-up 弹窗执行非 JSON 请求（如流式审计导出）。
  runWithStepUp: <T>(run: () => Promise<T>) => Promise<T>
  // 平台管理员未启用 TOTP：布局展示启用指引。
  mfaRequired: boolean
  // 重试计数：变更后重新挂载当前页，重新发起平台请求。
  retryNonce: number
  retry: () => void
}

const PlatformCtx = createContext<PlatformContextValue | null>(null)

interface PendingStepUp {
  promise: Promise<boolean>
  resolve: (ok: boolean) => void
}

export function PlatformProvider({ children }: { children: ReactNode }) {
  const [mfaRequired, setMfaRequired] = useState(false)
  const [stepUpOpen, setStepUpOpen] = useState(false)
  const [retryNonce, setRetryNonce] = useState(0)
  const pendingRef = useRef<PendingStepUp | null>(null)
  // 刚完成 step-up 的短暂宽限：避免并发请求中迟到的 403 再次弹窗。
  const verifiedAtRef = useRef(0)

  // 并发请求共享同一次二次验证弹窗；取消时全部得到 false。
  const requestStepUp = useCallback((): Promise<boolean> => {
    if (Date.now() - verifiedAtRef.current < 5000) return Promise.resolve(true)
    if (pendingRef.current) return pendingRef.current.promise
    let resolve: (ok: boolean) => void = () => {}
    const promise = new Promise<boolean>((r) => {
      resolve = r
    })
    pendingRef.current = { promise, resolve }
    setStepUpOpen(true)
    return promise
  }, [])

  const finishStepUp = useCallback((ok: boolean) => {
    const pending = pendingRef.current
    pendingRef.current = null
    setStepUpOpen(false)
    if (ok) {
      verifiedAtRef.current = Date.now()
      setMfaRequired(false)
    }
    pending?.resolve(ok)
  }, [])

  useEffect(() => {
    return () => {
      // 路由离开时释放等待中的请求，避免永久挂起。
      pendingRef.current?.resolve(false)
      pendingRef.current = null
    }
  }, [])

  const onMfaRequired = useCallback(() => setMfaRequired(true), [])

  const runWithStepUp = useCallback(
    <T,>(run: () => Promise<T>): Promise<T> =>
      callWithStepUp(run, { requestStepUp, onMfaRequired }),
    [requestStepUp, onMfaRequired],
  )

  const platformApi = useCallback(
    <T,>(path: string, init?: RequestInit): Promise<T> =>
      runWithStepUp(() => api<T>(path, init)),
    [runWithStepUp],
  )

  const retry = useCallback(() => {
    setMfaRequired(false)
    setRetryNonce((n) => n + 1)
  }, [])

  const value = useMemo<PlatformContextValue>(
    () => ({ platformApi, runWithStepUp, mfaRequired, retryNonce, retry }),
    [platformApi, runWithStepUp, mfaRequired, retryNonce, retry],
  )

  return (
    <PlatformCtx.Provider value={value}>
      {children}
      <PlatformStepUpModal
        open={stepUpOpen}
        onComplete={finishStepUp}
        onMfaRequired={onMfaRequired}
      />
    </PlatformCtx.Provider>
  )
}

export function usePlatform(): PlatformContextValue {
  const ctx = useContext(PlatformCtx)
  if (!ctx) throw new Error('usePlatform must be used within PlatformProvider')
  return ctx
}

function PageSpinner() {
  return (
    <div style={{ display: 'flex', justifyContent: 'center', paddingTop: 140 }}>
      <Spin size="large" />
    </div>
  )
}

// 仅 saas 平台管理员可进入；其余一律回首页（私有部署不展示平台入口）。
export function RequirePlatformAdmin({ children }: { children: ReactNode }) {
  const { authed, user, methods, methodsLoaded } = useAuth()
  const location = useLocation()
  if (authed === null || (authed && !methodsLoaded)) return <PageSpinner />
  if (!authed) return <Navigate to="/login" replace state={{ from: location }} />
  if (!user?.platform_admin || methods?.deployment_mode !== 'saas') {
    return <Navigate to="/" replace />
  }
  return <>{children}</>
}
