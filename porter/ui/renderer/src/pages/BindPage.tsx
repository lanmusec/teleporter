import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, Select, message } from 'antd'
import {
  ApiOutlined,
  KeyOutlined,
  LockOutlined,
  LogoutOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons'
import { Brand } from '../components'
import { useI18n } from '../i18n'
import {
  MAX_DEVICE_NAME_CHARS,
  deviceNameError,
  suggestedDeviceName,
} from '../../../src/shared/device-name'
import { LANGUAGES, type Language, type Translator } from '../../../src/shared/i18n'
import type {
  AppSettings,
  EnrollInput,
  IdentitySummary,
  EngineStatus,
} from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary | null
  status: EngineStatus
  settings: AppSettings
  encryptionAvailable: boolean
  secureStorageDegraded: boolean
  loggedOut: boolean
  defaultDeviceName: string
  onEnroll: (input: EnrollInput) => Promise<void>
  onLogout: () => Promise<void>
  onLanguageChange: (language: Language) => Promise<void>
}

interface Fields {
  center: string
  username: string
  password: string
  deviceName: string
}

export default function BindPage({
  identity,
  status,
  settings,
  encryptionAvailable,
  secureStorageDegraded,
  loggedOut,
  defaultDeviceName,
  onEnroll,
  onLogout,
  onLanguageChange,
}: Props) {
  const { t, language } = useI18n()
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [customName, setCustomName] = useState(false)
  const signedIn = identity?.loggedIn === true
  const relogin = identity !== null
  const suggested = suggestedDeviceName(identity?.deviceName, defaultDeviceName)
  const title = relogin ? t('bind.titleRelogin') : t('bind.titleBind')
  const subtitle = relogin ? t('bind.subtitleRelogin') : t('bind.subtitleBind')
  const notice = buildNotice(
    {
      encryptionAvailable,
      err,
      lastError: status.last_error,
      loggedOut,
    },
    t,
  )

  useEffect(() => {
    form.setFieldsValue({
      center: identity?.center ?? settings.center,
      username: '',
      password: '',
      deviceName: suggested,
    })
    // Reset only when the identity, center address, or default device name changes; switching language must not clear entered credentials.
  }, [form, identity, settings.center, suggested])

  const toggleCustomName = () => {
    if (customName) form.setFieldValue('deviceName', suggested)
    setCustomName(!customName)
  }

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await onEnroll({
        center: v.center.trim(),
        username: v.username.trim(),
        password: v.password,
        deviceName: v.deviceName.trim(),
      })
      message.success(t('bind.success'))
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const changeLanguage = async (value: Language) => {
    try {
      await onLanguageChange(value)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const clear = async () => {
    setBusy(true)
    setErr('')
    try {
      await onLogout()
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-shell">
      <section className="login-frame">
        <aside className="login-brand">
          <div className="login-brand__top">
            <Brand compact />
            <span className="login-brand__badge">secure v1</span>
          </div>
          <div className="login-brand__intro">
            <div className="eyebrow">Secure access fabric</div>
            <h1>
              {t('bind.brandHeadline1')}
              <br />
              {t('bind.brandHeadline2')}
            </h1>
            <p>{t('bind.brandIntro')}</p>
          </div>
          <div className="login-brand__meta">
            <span>
              <ApiOutlined /> relay-only
            </span>
            <span>
              <SafetyCertificateOutlined /> Ed25519
            </span>
            <span>
              <LockOutlined /> no default route
            </span>
          </div>
          <p className="login-brand__limit">{t('bind.brandLimit')}</p>
        </aside>

        <section className="login-main">
          <div className="login-mobile-brand">
            <Brand compact />
          </div>
          <header className="login-head">
            <div>
              <div className="eyebrow">Device enrollment</div>
              <h2>{title}</h2>
              <p>{subtitle}</p>
            </div>
            <div className="login-head__tools">
              <Select
                className="login-language"
                size="small"
                value={language}
                aria-label={t('settings.language')}
                options={LANGUAGES.map((item) => ({ value: item.value, label: item.label }))}
                onChange={(value) => void changeLanguage(value)}
              />
            </div>
          </header>

          {notice && (
            <Alert
              className="login-alert"
              type={notice.type}
              showIcon
              message={notice.message}
              description={notice.description}
            />
          )}

          {encryptionAvailable && secureStorageDegraded && (
            <Alert
              className="login-alert login-alert--degraded"
              type="warning"
              showIcon
              message={t('bind.storageDegradedTitle')}
              description={t('bind.storageDegradedBody')}
            />
          )}

          <Form form={form} layout="vertical" requiredMark={false} className="login-form">
            <Form.Item
              label={t('bind.center')}
              name="center"
              rules={[{ required: true, message: t('bind.centerRequired') }]}
              extra={t('bind.centerExtra')}
            >
              <Input prefix={<ApiOutlined />} placeholder="/ip4/…/udp/4001/quic-v1/p2p/…" className="mono" />
            </Form.Item>
            <div className="form-row">
              <Form.Item
                label={t('bind.username')}
                name="username"
                rules={[{ required: true, message: t('bind.usernameRequired') }]}
              >
                <Input autoComplete="username" />
              </Form.Item>
              <Form.Item
                label={t('bind.password')}
                name="password"
                rules={[{ required: true, message: t('bind.passwordRequired') }]}
              >
                <Input.Password prefix={<KeyOutlined />} autoComplete="current-password" />
              </Form.Item>
            </div>
            <Form.Item
              label={
                <span className="device-name-label">
                  {t('bind.deviceName')}
                  <Button type="link" size="small" onClick={toggleCustomName}>
                    {customName ? t('bind.useDefault') : t('bind.custom')}
                  </Button>
                </span>
              }
              name="deviceName"
              rules={[
                {
                  validator: (_, value) => {
                    const error = deviceNameError(String(value ?? ''), language)
                    return error ? Promise.reject(new Error(error)) : Promise.resolve()
                  },
                },
              ]}
              extra={
                relogin ? t('bind.deviceNameExtraExisting') : t('bind.deviceNameExtra')
              }
            >
              <Input
                className={`device-name-input${customName ? '' : ' is-locked'}`}
                readOnly={!customName}
                maxLength={MAX_DEVICE_NAME_CHARS}
                placeholder={suggested}
              />
            </Form.Item>
            <Button
              type="primary"
              size="large"
              block
              loading={busy}
              disabled={!encryptionAvailable}
              onClick={() => void submit()}
            >
              {relogin ? t('bind.submitLogin') : t('bind.submitBind')}
            </Button>
          </Form>

          {signedIn && (
            <div className="login-account">
              <span className="kicker">
                {t('bind.boundAs', { name: identity?.deviceName ?? '' })}
              </span>
              <Popconfirm
                title={t('bind.logoutTitle')}
                description={t('bind.logoutBody')}
                okText={t('bind.logout')}
                cancelText={t('bind.cancel')}
                styles={{ root: { maxWidth: 320 } }}
                onConfirm={() => void clear()}
              >
                <Button size="small" danger icon={<LogoutOutlined />} loading={busy}>
                  {t('bind.logout')}
                </Button>
              </Popconfirm>
            </div>
          )}

          <p className="login-hint">{t('bind.hint')}</p>
        </section>
      </section>
    </div>
  )
}

interface Notice {
  type: 'error' | 'warning' | 'success'
  message: string
  description?: string
}

function buildNotice(
  input: {
    encryptionAvailable: boolean
    err: string
    lastError?: string
    loggedOut: boolean
  },
  t: Translator,
): Notice | null {
  if (!input.encryptionAvailable) {
    return {
      type: 'error',
      message: t('bind.storageMissingTitle'),
      description: t('bind.storageMissingBody'),
    }
  }
  if (input.err) return { type: 'error', message: input.err }
  if (input.lastError) return { type: 'warning', message: input.lastError }
  if (input.loggedOut) {
    return {
      type: 'success',
      message: t('bind.loggedOutTitle'),
      description: t('bind.loggedOutBody'),
    }
  }
  return null
}
