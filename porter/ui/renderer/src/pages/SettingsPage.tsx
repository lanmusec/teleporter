import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, Select, Switch, message } from 'antd'
import { PageHeader } from '../components'
import { shortID } from '../format'
import { useI18n } from '../i18n'
import { LANGUAGES, translate, type Language } from '../../../src/shared/i18n'
import { systemProxyStatusText } from '../../../src/shared/system-proxy'
import type {
  AppSettings,
  EngineStatus,
  IdentitySummary,
  SystemProxyState,
} from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary
  settings: AppSettings
  status: EngineStatus
  systemProxy: SystemProxyState
  version: string
  platform: string
  onSave: (patch: Partial<AppSettings>) => Promise<void>
  onSetSystemProxy: (enabled: boolean) => Promise<SystemProxyState>
  onUninstallSystemProxy: () => Promise<SystemProxyState>
}

interface Fields {
  language: Language
  center: string
  socksListen: string
  httpListen: string
  preferredGateway: string
  udpEnabled: boolean
  autoStart: boolean
  closeToTray: boolean
}

export default function SettingsPage({
  identity,
  settings,
  status,
  systemProxy,
  version,
  platform,
  onSave,
  onSetSystemProxy,
  onUninstallSystemProxy,
}: Props) {
  const { t, language } = useI18n()
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [proxyBusy, setProxyBusy] = useState(false)
  const [err, setErr] = useState('')

  useEffect(() => {
    form.setFieldsValue({
      language: settings.language,
      center: settings.center,
      socksListen: settings.socksListen,
      httpListen: settings.httpListen,
      preferredGateway: settings.preferredGateway,
      udpEnabled: settings.udpEnabled,
      autoStart: settings.autoStart,
      closeToTray: settings.closeToTray,
    })
  }, [form, settings])

  const save = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await onSave({
        language: v.language,
        center: v.center.trim(),
        socksListen: v.socksListen.trim(),
        httpListen: v.httpListen.trim(),
        preferredGateway: v.preferredGateway || '',
        udpEnabled: v.udpEnabled,
        autoStart: v.autoStart,
        closeToTray: v.closeToTray,
      })
      message.success(translate(v.language, 'settings.saved'))
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const toggleProxy = async (enabled: boolean) => {
    setProxyBusy(true)
    setErr('')
    try {
      await onSetSystemProxy(enabled)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setProxyBusy(false)
    }
  }

  const removeHelper = async () => {
    setProxyBusy(true)
    setErr('')
    try {
      const state = await onUninstallSystemProxy()
      message.success(state.message || t('settings.removeSuccess'))
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setProxyBusy(false)
    }
  }

  const gateways = status.gateways ?? []
  const proxyTransient =
    systemProxy.phase === 'installing' ||
    systemProxy.phase === 'enabling' ||
    systemProxy.phase === 'restoring'
  const proxyToggleDisabled =
    proxyBusy ||
    proxyTransient ||
    systemProxy.phase === 'unsupported' ||
    (status.state !== 'online' && systemProxy.phase !== 'active')
  const canUninstall = !proxyBusy && systemProxy.phase !== 'unsupported'

  return (
    <div className="page">
      <PageHeader
        eyebrow="Preferences"
        title={t('settings.title')}
        description={t('settings.description')}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Form form={form} layout="vertical" requiredMark={false} className="settings-form">
        <section className="panel">
          <div className="eyebrow">Interface</div>
          <h2>{t('settings.languageTitle')}</h2>
          <Form.Item
            label={t('settings.language')}
            name="language"
            rules={[{ required: true, message: t('settings.languageRequired') }]}
            extra={t('settings.languageExtra')}
          >
            <Select
              options={LANGUAGES.map((item) => ({
                value: item.value,
                label: item.label,
              }))}
            />
          </Form.Item>
        </section>
        <section className="panel">
          <div className="eyebrow">Binding</div>
          <h2>{t('settings.bindingTitle')}</h2>
          <Form.Item
            label={t('settings.center')}
            name="center"
            rules={[{ required: true, message: t('settings.centerRequired') }]}
          >
            <Input className="mono" />
          </Form.Item>
          <Form.Item label={t('settings.deviceName')} extra={t('settings.deviceNameExtra')}>
            <Input className="device-name-input is-locked" value={identity.deviceName} readOnly />
          </Form.Item>
          <p className="kicker">{t('settings.centerChangeHint')}</p>
        </section>
        <section className="panel">
          <div className="eyebrow">Proxy</div>
          <h2>{t('settings.proxyTitle')}</h2>
          <Form.Item
            label={t('settings.socksListen')}
            name="socksListen"
            rules={[
              { required: true, message: t('settings.listenRequired') },
              { pattern: /^(127\.0\.0\.1|\[::1\]):\d{1,5}$/, message: t('settings.listenPattern') },
            ]}
            extra={t('settings.socksExtra')}
          >
            <Input className="mono" />
          </Form.Item>
          <Form.Item
            label={t('settings.httpListen')}
            name="httpListen"
            rules={[
              { required: true, message: t('settings.listenRequired') },
              { pattern: /^(127\.0\.0\.1|\[::1\]):\d{1,5}$/, message: t('settings.listenPattern') },
            ]}
            extra={t('settings.httpExtra')}
          >
            <Input className="mono" />
          </Form.Item>
          <Form.Item
            label={t('settings.udp')}
            name="udpEnabled"
            valuePropName="checked"
            extra={t('settings.udpExtra')}
          >
            <Switch
              checkedChildren={t('settings.enabled')}
              unCheckedChildren={t('settings.disabled')}
            />
          </Form.Item>
          <Form.Item label={t('settings.preferredGateway')} name="preferredGateway">
            <Select
              allowClear
              placeholder={t('settings.autoSelect')}
              options={gateways.map((g) => ({
                value: g.peer_id,
                label: `${shortID(g.peer_id, 16)}${g.latency_ms ? ` · ${g.latency_ms}ms` : ''} · ${(g.egress_cidrs ?? []).join(', ') || t('settings.noEgress')}`,
              }))}
            />
          </Form.Item>
        </section>
        <section className="panel">
          <div className="eyebrow">System proxy</div>
          <h2>{t('settings.systemProxyTitle')}</h2>
          <div className="settings-row">
            <div>
              <div className="settings-row__label">{t('settings.oneClickProxy')}</div>
              <div className="kicker">{t('settings.oneClickProxyHint')}</div>
            </div>
            <Switch
              checked={systemProxy.desired}
              loading={proxyTransient || proxyBusy}
              disabled={proxyToggleDisabled}
              checkedChildren={t('settings.on')}
              unCheckedChildren={t('settings.off')}
              onChange={(checked) => void toggleProxy(checked)}
            />
          </div>
          <div className="settings-proxy-status">
            <span className={`status-pill is-${phaseTone(systemProxy.phase)}`}>
              <span className="status-pill__dot" />
              {systemProxyStatusText(systemProxy, language)}
            </span>
            {systemProxy.message && <span className="kicker">{systemProxy.message}</span>}
            {systemProxy.helperVersion && (
              <span className="kicker">
                {t('settings.componentVersion', { version: systemProxy.helperVersion })}
              </span>
            )}
          </div>
          {systemProxy.phase === 'conflict' && (
            <Alert
              type="warning"
              showIcon
              style={{ marginTop: 12 }}
              message={t('settings.conflictTitle')}
              description={t('settings.conflictBody')}
            />
          )}
          <div className="notice" style={{ marginTop: 14 }}>
            <span>{t('settings.behaviorTitle')}</span>
            <p>{t('settings.behaviorBody')}</p>
          </div>
          <div className="settings-helper-actions">
            <Popconfirm
              title={t('settings.removeTitle')}
              description={t('settings.removeBody')}
              okText={t('settings.removeOk')}
              cancelText={t('account.cancel')}
              onConfirm={() => void removeHelper()}
            >
              <Button danger size="small" disabled={!canUninstall} loading={proxyBusy}>
                {t('settings.removeHelper')}
              </Button>
            </Popconfirm>
          </div>
        </section>
        <section className="panel">
          <div className="eyebrow">Lifecycle</div>
          <h2>{t('settings.lifecycleTitle')}</h2>
          <Form.Item label={t('settings.autoStart')} name="autoStart" valuePropName="checked">
            <Switch checkedChildren={t('settings.on')} unCheckedChildren={t('settings.off')} />
          </Form.Item>
          <Form.Item
            label={t('settings.closeToTray')}
            name="closeToTray"
            valuePropName="checked"
          >
            <Switch checkedChildren={t('settings.collapse')} unCheckedChildren={t('settings.quit')} />
          </Form.Item>
        </section>
        <div className="settings-actions">
          <Button type="primary" loading={busy} onClick={() => void save()}>
            {t('settings.save')}
          </Button>
          <span className="kicker">
            tporter {version} · {platform}
          </span>
        </div>
      </Form>
    </div>
  )
}

function phaseTone(phase: SystemProxyState['phase']): string {
  if (phase === 'active') return 'ok'
  if (phase === 'conflict' || phase === 'error') return 'bad'
  if (phase === 'installing' || phase === 'enabling' || phase === 'restoring' || phase === 'pending') {
    return 'busy'
  }
  return 'idle'
}
