import { useState } from 'react'
import { Button, Tag, message } from 'antd'
import {
  ApiOutlined,
  ClockCircleOutlined,
  CloudServerOutlined,
  LaptopOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { CopyValue, PageHeader, StatusPill } from '../components'
import { expiry, remainingUntil, shortID } from '../format'
import { useI18n } from '../i18n'
import type { EngineStatus, IdentitySummary } from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary
  status: EngineStatus
  onRefresh: () => Promise<void>
}

export default function DevicePage({ identity, status, onRefresh }: Props) {
  const { t, language } = useI18n()
  const [busy, setBusy] = useState(false)
  const refresh = async () => {
    setBusy(true)
    try {
      await onRefresh()
      message.success(t('device.refreshed'))
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const networks = status.networks ?? []
  const peerId = status.peer_id ?? identity.peerId ?? ''
  const deviceId = status.device_id ?? identity.deviceId
  const userId = status.user_id
  const expiresAt = status.credential_expires_at
  const networkHint = networks.length
    ? networks
        .slice(0, 2)
        .map((n) => n.name || n.id)
        .join(' · ')
    : t('device.noNetworkAccess')

  return (
    <div className="page page--device">
      <PageHeader
        eyebrow="This device"
        title={t('device.title')}
        description={t('device.description')}
      />

      <div className="device-stats">
        <section className="device-stat">
          <div className="device-stat__top">
            <span>{t('device.connection')}</span>
            <ApiOutlined />
          </div>
          <div className="device-stat__value device-stat__value--pill">
            <StatusPill state={status.state} />
          </div>
          <div className="device-stat__hint mono">{status.socks_addr ?? t('device.localProxyOff')}</div>
        </section>
        <section className="device-stat">
          <div className="device-stat__top">
            <span>{t('device.credentialRemaining')}</span>
            <ClockCircleOutlined />
          </div>
          <div className="device-stat__value">{remainingUntil(expiresAt, Date.now(), language)}</div>
          <div className="device-stat__hint">
            {expiresAt
              ? t('device.expiresAt', { time: expiry(expiresAt, language) })
              : t('device.notIssued')}
          </div>
        </section>
        <section className="device-stat">
          <div className="device-stat__top">
            <span>{t('device.networksCovered')}</span>
            <CloudServerOutlined />
          </div>
          <div className="device-stat__value">
            {networks.length}
            <small>{t('device.networksUnit')}</small>
          </div>
          <div className="device-stat__hint">{networkHint}</div>
        </section>
        <section className="device-stat">
          <div className="device-stat__top">
            <span>{t('device.deviceNumber')}</span>
            <LaptopOutlined />
          </div>
          <div className="device-stat__value">
            {deviceId ? `#${deviceId}` : '—'}
            <small>
              {userId ? t('device.user', { id: userId }) : t('device.userUnknown')}
            </small>
          </div>
          <div className="device-stat__hint">{identity.deviceName}</div>
        </section>
      </div>

      <div className="device-stack">
        <section className="panel device-card">
          <div className="device-card__lead">
            <div className="device-card__title">
              <div className="eyebrow">Identity</div>
              <h2>{identity.deviceName}</h2>
            </div>
            <div className="device-peer">
              <span className="kicker">PeerID</span>
              {peerId ? (
                <CopyValue value={peerId} display={shortID(peerId, 25)} />
              ) : (
                <span className="mono">—</span>
              )}
            </div>
          </div>
          <dl className="device-facts device-facts--identity">
            <div>
              <dt>{t('device.deviceId')}</dt>
              <dd className="mono">{deviceId ?? '—'}</dd>
            </div>
            <div>
              <dt>{t('device.userId')}</dt>
              <dd className="mono">{userId ?? '—'}</dd>
            </div>
            <div>
              <dt>{t('device.center')}</dt>
              <dd className="mono">{identity.center}</dd>
            </div>
          </dl>
        </section>

        <section className="panel device-card">
          <div className="device-card__lead">
            <div className="device-card__title">
              <div className="eyebrow">Credential</div>
              <h2>{expiresAt ? t('device.shortCredential') : t('device.notIssuedTitle')}</h2>
            </div>
            <div className="device-card__actions">
              <Button icon={<ReloadOutlined />} loading={busy} onClick={() => void refresh()}>
                {t('device.refreshCredential')}
              </Button>
            </div>
          </div>
          <dl className="device-facts device-facts--credential">
            <div>
              <dt>{t('device.expiresAtLabel')}</dt>
              <dd>{expiry(expiresAt, language)}</dd>
            </div>
            <div>
              <dt>{t('device.renewal')}</dt>
              <dd>{t('device.renewalValue')}</dd>
            </div>
            <div>
              <dt>{t('device.storage')}</dt>
              <dd>{t('device.storageValue')}</dd>
            </div>
          </dl>
        </section>
      </div>

      <div className="device-bottom">
        <section className="panel device-card">
          <div className="device-section-head">
            <div>
              <div className="eyebrow">Networks</div>
              <h2>{t('device.networksTitle')}</h2>
            </div>
            <span className="kicker">{t('device.networkCount', { count: networks.length })}</span>
          </div>
          <div className="tag-row">
            {networks.map((n) => (
              <Tag key={n.uid} className="mono">
                {n.name || n.id} · #{n.uid}
              </Tag>
            ))}
            {!networks.length && <span className="kicker">—</span>}
          </div>
        </section>

        <aside className="device-revoke">
          <div className="eyebrow">Revoke</div>
          <h2>{t('device.revokeTitle')}</h2>
          <p>{t('device.revokeBody')}</p>
        </aside>
      </div>
    </div>
  )
}
