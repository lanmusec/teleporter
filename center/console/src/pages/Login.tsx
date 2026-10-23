import { useState } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Alert, Button, Form, Input } from 'antd'
import { useTranslation } from 'react-i18next'
import { ApiError } from '../api'
import { useAuth } from '../auth'
import { loginErrorKey } from '../auth-utils'
import BrandMark from '../components/BrandMark'
import LocaleSwitch from '../components/LocaleSwitch'
import { translate } from '../i18n'
import type { LoginPayload } from '../types'

interface Fields {
  username: string
  password: string
}

export default function Login() {
  const { t } = useTranslation()
  const { authed, login } = useAuth()
  const nav = useNavigate()
  const location = useLocation()
  const intendedDest =
    (location.state as { from?: { pathname?: string } } | null)?.from?.pathname ?? '/'

  const [busy, setBusy] = useState(false)
  const [errKey, setErrKey] = useState('')

  if (authed) return <Navigate to={intendedDest} replace />

  const onFinish = async (v: Fields) => {
    setBusy(true)
    setErrKey('')
    try {
      const payload: LoginPayload = { username: v.username, password: v.password }
      await login(payload)
      nav(intendedDest, { replace: true })
    } catch (e) {
      const ae = e as ApiError
      setErrKey(loginErrorKey(ae.code || ae.message))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-shell">
      <section className="login-stage">
        <div className="login-stage__brand">
          <BrandMark size={32} />
          <div>
            <div className="login-stage__word">teleporter</div>
            <div className="login-stage__eyebrow">Private network fabric</div>
          </div>
        </div>

        <div className="login-stage__center">
          <div className="login-stage__portal">
            <BrandMark size={112} />
            <div className="login-stage__path">
              <span>Identity</span>
              <span>Private route</span>
              <span>Audit trail</span>
            </div>
          </div>
          <h1 className="login-stage__title">{t('auth.stageTitle')}</h1>
          <p className="login-stage__sub">{t('auth.stageSubtitle')}</p>
        </div>

        <div className="login-stage__foot">
          <span>Local auth</span>
          <span>Single tenant</span>
          <span>No external dependency</span>
        </div>
      </section>

      <section className="login-panel">
        <div className="login-locale">
          <LocaleSwitch />
        </div>
        <div className="login-card">
          <div className="eyebrow login-card__eyebrow">Control plane access</div>
          <h2 className="login-card__title">{t('auth.loginTitle')}</h2>
          <p className="login-card__sub">{t('auth.loginSubtitle')}</p>

          {errKey && (
            <Alert
              type="error"
              showIcon
              message={translate(errKey)}
              style={{ marginBottom: 16 }}
            />
          )}

          <Form<Fields> layout="vertical" requiredMark={false} onFinish={(v) => void onFinish(v)}>
            <Form.Item
              label={t('common.username')}
              name="username"
              rules={[{ required: true, message: t('auth.usernameRequired') }]}
            >
              <Input autoComplete="username" autoFocus />
            </Form.Item>
            <Form.Item
              label={t('common.password')}
              name="password"
              rules={[{ required: true, message: t('auth.passwordRequired') }]}
            >
              <Input.Password autoComplete="current-password" />
            </Form.Item>
            <Button type="primary" htmlType="submit" block loading={busy}>
              {t('auth.submit')}
            </Button>
          </Form>

          <div className="login-card__foot">{t('auth.footer')}</div>
        </div>
      </section>
    </div>
  )
}
