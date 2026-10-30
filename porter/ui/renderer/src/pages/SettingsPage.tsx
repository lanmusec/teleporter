import { useEffect, useState } from 'react'
import { Alert, Button, Form, Select, Switch, Tag, message } from 'antd'
import { PageHeader } from '../components'
import { shortID } from '../format'
import { useI18n } from '../i18n'
import { LANGUAGES, translate, type Language } from '../../../src/shared/i18n'
import type { AppSettings, EngineStatus, HelperState, IdentitySummary } from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary
  settings: AppSettings
  status: EngineStatus
  helper: HelperState
  version: string
  platform: string
  onSave: (patch: Partial<AppSettings>) => Promise<void>
  onRepairHelper: () => Promise<HelperState>
}

interface Fields {
  language: Language
  autoStart: boolean
  closeToTray: boolean
  relayOnly: boolean
}

export default function SettingsPage({
  identity,
  settings,
  status,
  helper,
  version,
  platform,
  onSave,
  onRepairHelper,
}: Props) {
  const { t } = useI18n()
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [helperBusy, setHelperBusy] = useState(false)
  const [err, setErr] = useState('')

  useEffect(() => {
    form.setFieldsValue({
      language: settings.language,
      autoStart: settings.autoStart,
      closeToTray: settings.closeToTray,
      relayOnly: settings.relayOnly,
    })
  }, [form, settings])

  const save = async () => {
    const values = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await onSave(values)
      message.success(translate(values.language, 'settings.saved'))
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const repair = async () => {
    setHelperBusy(true)
    try {
      const next = await onRepairHelper()
      if (next.phase === 'error' || next.phase === 'not_installed') {
        message.error(next.message || t(`helper.${next.phase}`))
      } else {
        message.success(t(`helper.${next.phase}`))
      }
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setHelperBusy(false)
    }
  }

  return (
    <div className="page">
      <PageHeader eyebrow="Preferences" title={t('settings.title')} description={t('settings.description')} />

      {err && <Alert type="error" showIcon message={err} />}

      <section className="panel">
        <Form form={form} layout="vertical" requiredMark={false} onFinish={() => void save()}>
          <Form.Item label={t('settings.language')} name="language">
            <Select options={LANGUAGES.map((item) => ({ value: item.value, label: item.label }))} />
          </Form.Item>
          <Form.Item label={t('settings.startup')}>
            <div className="settings-switches">
              <Form.Item name="autoStart" valuePropName="checked" noStyle>
                <Switch /> <span>{t('settings.autoStart')}</span>
              </Form.Item>
              <Form.Item name="closeToTray" valuePropName="checked" noStyle>
                <Switch /> <span>{t('settings.closeToTray')}</span>
              </Form.Item>
            </div>
          </Form.Item>
          <Form.Item label={t('settings.dataPath')}>
            <div className="settings-switches">
              <Form.Item name="relayOnly" valuePropName="checked" noStyle>
                <Switch /> <span>{t('settings.relayOnly')}</span>
              </Form.Item>
            </div>
            <div className="kicker">{t('settings.relayOnlyHint')}</div>
          </Form.Item>
          <Button type="primary" htmlType="submit" loading={busy}>
            {t('settings.save')}
          </Button>
        </Form>
      </section>

      <section className="panel">
        <div className="panel-head">
          <div>
            <div className="eyebrow">Privileged capture</div>
            <h2>{t('settings.helperTitle')}</h2>
          </div>
          <Tag color={helper.phase === 'ready' ? 'green' : helper.phase === 'error' ? 'red' : 'default'}>
            {t(`helper.${helper.phase}`)}
          </Tag>
        </div>
        <p className="kicker">{t('settings.helperDescription')}</p>
        <div className="device-grid">
          <div className="device-stat">
            <span className="kicker">{t('helper.phase')}</span>
            <div className="device-stat__hint mono">{t(`helper.${helper.phase}`)}</div>
          </div>
          <div className="device-stat">
            <span className="kicker">endpoint</span>
            <div className="device-stat__hint mono">{helper.endpoint || '—'}</div>
          </div>
          <div className="device-stat">
            <span className="kicker">{t('settings.capture')}</span>
            <div className="device-stat__hint mono">{status.capture_state || 'disabled'}</div>
          </div>
        </div>
        {helper.message && <Alert type="warning" showIcon message={helper.message} />}
        <div className="panel-actions">
          <Button loading={helperBusy} onClick={() => void repair()}>
            {t('settings.helperRetry')}
          </Button>
          <span className="kicker">{t('settings.helperRetryHint')}</span>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <div>
            <div className="eyebrow">Device</div>
            <h2>{t('settings.device')}</h2>
          </div>
        </div>
        <div className="device-grid">
          <div className="device-stat">
            <span className="kicker">{t('settings.center')}</span>
            <div className="device-stat__hint mono">{identity.center ?? '—'}</div>
          </div>
          <div className="device-stat">
            <span className="kicker">{t('settings.deviceName')}</span>
            <div className="device-stat__hint mono">{identity.deviceName}</div>
          </div>
          <div className="device-stat">
            <span className="kicker">{t('device.peerId')}</span>
            <div className="device-stat__hint mono">{shortID(identity.peerId ?? '', 28)}</div>
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <div>
            <div className="eyebrow">About</div>
            <h2>{t('settings.diagnostics')}</h2>
          </div>
        </div>
        <div className="device-grid">
          <div className="device-stat">
            <span className="kicker">{t('settings.version')}</span>
            <div className="device-stat__hint mono">{version}</div>
          </div>
          <div className="device-stat">
            <span className="kicker">{t('settings.platform')}</span>
            <div className="device-stat__hint mono">{platform}</div>
          </div>
          <div className="device-stat">
            <span className="kicker">{t('settings.engineState')}</span>
            <div className="device-stat__hint mono">{status.state}</div>
          </div>
        </div>
        <p className="kicker">{t('settings.noProxy')}</p>
      </section>
    </div>
  )
}
