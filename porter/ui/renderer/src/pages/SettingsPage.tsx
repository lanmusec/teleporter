import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, Select, Switch, Tag, message } from 'antd'
import { PageHeader } from '../components'
import { shortID } from '../format'
import { useI18n } from '../i18n'
import { LANGUAGES, translate, type Language } from '../../../src/shared/i18n'
import { systemProxyStatusText } from '../../../src/shared/system-proxy'
import { normalizeTunDnsSuffixes, TUN_FIXED } from '../../../src/shared/tun'
import { tunPhaseText, tunPhaseTone, tunWarningText } from '../../../src/shared/tun-status'
import type {
  AppSettings,
  EngineStatus,
  IdentitySummary,
  SystemProxyState,
  TrafficMode,
  TrafficModeState,
  TunState,
} from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary
  settings: AppSettings
  status: EngineStatus
  mode: TrafficMode
  switching: boolean
  modeMessage?: string
  tun: TunState
  systemProxy: SystemProxyState
  version: string
  platform: string
  onSave: (patch: Partial<AppSettings>) => Promise<void>
  onSetTrafficMode: (mode: TrafficMode) => Promise<TrafficModeState>
  onUninstallTunHelper: () => Promise<TunState>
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
  tunDnsFallback: boolean
  tunDnsSuffixes: string[]
}

export default function SettingsPage({
  identity,
  settings,
  status,
  mode,
  switching,
  modeMessage,
  tun,
  systemProxy,
  version,
  platform,
  onSave,
  onSetTrafficMode,
  onUninstallTunHelper,
  onSetSystemProxy,
  onUninstallSystemProxy,
}: Props) {
  const { t, language } = useI18n()
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [proxyBusy, setProxyBusy] = useState(false)
  const [modeBusy, setModeBusy] = useState(false)
  const [tunBusy, setTunBusy] = useState(false)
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
      tunDnsFallback: settings.tunDnsFallback,
      tunDnsSuffixes: settings.tunDnsSuffixes,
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
        tunDnsFallback: v.tunDnsFallback ?? settings.tunDnsFallback,
        tunDnsSuffixes: normalizeTunDnsSuffixes(
          v.tunDnsSuffixes ?? settings.tunDnsSuffixes,
        ),
      })
      message.success(translate(v.language, 'settings.saved'))
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const switchMode = async (next: TrafficMode) => {
    if (next === 'proxy' && mode === 'proxy') return
    setModeBusy(true)
    setErr('')
    try {
      await onSetTrafficMode(next)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setModeBusy(false)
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

  const removeProxyHelper = async () => {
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

  const removeTunHelper = async () => {
    setTunBusy(true)
    setErr('')
    try {
      const state = await onUninstallTunHelper()
      if (state.phase === 'conflict' || state.phase === 'error') {
        setErr(t('settings.tunRemoveBlocked'))
      } else {
        message.success(state.message || t('tun.msg.removed'))
      }
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setTunBusy(false)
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
  const modePending = switching || modeBusy
  const tunRetrying = modePending || tunBusy
  const egress = tun.egressCidrs ?? []
  const warnings = tun.warnings ?? []
  const conflicts = tun.conflicts ?? []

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
          <div className="eyebrow">Access mode</div>
          <h2>{t('settings.modeTitle')}</h2>
          <p className="kicker">{t('settings.modeDescription')}</p>
          <div className="mode-choice" role="radiogroup" aria-label={t('trafficMode.title')}>
            {(['proxy', 'tun'] as const).map((option) => {
              const selected = mode === option
              const disabled =
                modePending || (option === 'tun' && tun.phase === 'unsupported')
              return (
                <button
                  key={option}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  className={`mode-option${selected ? ' is-active' : ''}`}
                  disabled={disabled}
                  onClick={() => void switchMode(option)}
                >
                  <span className="mode-option__head">
                    <span className="mode-option__name">
                      {option === 'tun' ? t('trafficMode.tun') : t('trafficMode.proxy')}
                    </span>
                    {selected && <Tag color="green">{t('trafficMode.current')}</Tag>}
                  </span>
                  <span className="mode-option__desc">
                    {option === 'tun' ? t('trafficMode.tunHint') : t('trafficMode.proxyHint')}
                  </span>
                </button>
              )
            })}
          </div>
          <div className="mode-meta">
            {modePending && <span className="kicker">{t('trafficMode.switching')}</span>}
            <span className="kicker">{t('trafficMode.firstRunHint')}</span>
            <span className="kicker">{t('trafficMode.offlineHint')}</span>
          </div>
          {modeMessage && (
            <Alert
              type="warning"
              showIcon
              style={{ marginTop: 12 }}
              message={modeMessage}
            />
          )}
          {mode === 'tun' && (
            <div className="notice" style={{ marginTop: 14 }}>
              <span>{t('settings.tunTitle')}</span>
              <p>{t('settings.tunPausedProxy')}</p>
            </div>
          )}
        </section>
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
        {mode === 'proxy' ? (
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
              <span className={`status-pill is-${proxyPhaseTone(systemProxy.phase)}`}>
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
                onConfirm={() => void removeProxyHelper()}
              >
                <Button danger size="small" disabled={!canUninstall} loading={proxyBusy}>
                  {t('settings.removeHelper')}
                </Button>
              </Popconfirm>
            </div>
          </section>
        ) : (
          <section className="panel">
            <div className="panel-head">
              <div>
                <div className="eyebrow">TUN</div>
                <h2>{t('settings.tunTitle')}</h2>
              </div>
              <span className={`status-pill is-${tunPhaseTone(tun.phase)}`}>
                <span className="status-pill__dot" />
                {tunPhaseText(tun.phase, language)}
              </span>
            </div>
            <p className="kicker">{t('settings.tunDescription')}</p>
            {tun.helperVersion && (
              <div className="settings-proxy-status">
                <span className="kicker">
                  {t('settings.componentVersion', { version: tun.helperVersion })}
                </span>
              </div>
            )}
            {tun.message && !conflicts.length && (
              <p className="mode-message">{tun.message}</p>
            )}
            {conflicts.length > 0 && (
              <Alert
                type="error"
                showIcon
                style={{ marginTop: 12 }}
                message={t('settings.tunConflictTitle')}
                description={conflicts.join('; ')}
              />
            )}
            {warnings.length > 0 && (
              <Alert
                type="warning"
                showIcon
                style={{ marginTop: 12 }}
                message={t('settings.tunWarningTitle')}
                description={
                  <ul className="tun-warning-list">
                    {warnings.map((warning) => (
                      <li key={`${warning.code}:${warning.detail ?? ''}`}>
                        {tunWarningText(warning, language)}
                      </li>
                    ))}
                  </ul>
                }
              />
            )}
            <div className="tun-facts">
              <div className="tun-fact">
                <span className="kicker">{t('settings.tunInterface')}</span>
                <span className="mono tun-fact__value">
                  {tun.interfaceName || t('settings.tunInterfaceNone')}
                </span>
              </div>
              <div className="tun-fact">
                <span className="kicker">{t('settings.tunEgressList')}</span>
                <span className="tun-fact__value">
                  {t('settings.tunCapturedCount', { count: egress.length })}
                </span>
              </div>
              <div className="tun-fact">
                <span className="kicker">{t('settings.tunDns')}</span>
                <span className="mono tun-fact__value">{tun.dnsAddr || TUN_FIXED.dnsAddr}</span>
              </div>
              <div className="tun-fact">
                <span className="kicker">{t('settings.tunFakeIp')}</span>
                <span className="mono tun-fact__value">
                  {tun.fakeIpCidr || TUN_FIXED.fakeIpCidr}
                </span>
              </div>
              <div className="tun-fact">
                <span className="kicker">{t('settings.tunMtu')}</span>
                <span className="mono tun-fact__value">{TUN_FIXED.mtu}</span>
              </div>
            </div>
            <div className="tag-row tun-egress">
              {egress.length ? (
                egress.map((cidr) => (
                  <Tag className="mono" key={cidr}>
                    {cidr}
                  </Tag>
                ))
              ) : (
                <span className="kicker">{t('settings.tunNoEgress')}</span>
              )}
            </div>
            {tun.phase !== 'active' && (
              <div className="notice notice--warn" style={{ marginTop: 14 }}>
                <span>{tunPhaseText(tun.phase, language)}</span>
                <p>{t('settings.tunNotActiveHint')}</p>
              </div>
            )}
            <Form.Item
              label={t('settings.tunDnsFallback')}
              name="tunDnsFallback"
              valuePropName="checked"
              extra={t('settings.tunDnsFallbackExtra')}
            >
              <Switch checkedChildren={t('settings.on')} unCheckedChildren={t('settings.off')} />
            </Form.Item>
            <Form.Item
              label={t('settings.tunDnsSuffixes')}
              name="tunDnsSuffixes"
              extra={t('settings.tunDnsSuffixesExtra')}
            >
              <Select
                mode="tags"
                tokenSeparators={[',', ' ']}
                placeholder={t('settings.tunDnsSuffixesPlaceholder')}
                className="mono"
              />
            </Form.Item>
            <div className="settings-helper-actions">
              <Button
                size="small"
                loading={tunRetrying}
                disabled={modePending}
                onClick={() => void switchMode('tun')}
              >
                {t('settings.tunRetry')}
              </Button>
              <Popconfirm
                title={t('settings.tunRemoveTitle')}
                description={t('settings.tunRemoveBody')}
                okText={t('settings.removeOk')}
                cancelText={t('account.cancel')}
                onConfirm={() => void removeTunHelper()}
              >
                <Button danger size="small" disabled={modePending} loading={tunBusy}>
                  {t('settings.tunRemove')}
                </Button>
              </Popconfirm>
            </div>
          </section>
        )}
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

function proxyPhaseTone(phase: SystemProxyState['phase']): string {
  if (phase === 'active') return 'ok'
  if (phase === 'conflict' || phase === 'error') return 'bad'
  if (phase === 'installing' || phase === 'enabling' || phase === 'restoring' || phase === 'pending') {
    return 'busy'
  }
  return 'idle'
}
