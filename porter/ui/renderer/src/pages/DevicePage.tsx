import { Button } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { CopyValue, PageHeader } from '../components'
import { remainingUntil, shortID } from '../format'
import { useI18n } from '../i18n'
import type { EngineStatus, IdentitySummary } from '../../../src/shared/types'

export default function DevicePage({
  identity,
  status,
  onRefresh,
}: {
  identity: IdentitySummary
  status: EngineStatus
  onRefresh: () => Promise<void>
}) {
  const { t, language } = useI18n()
  const rows = [
    { label: t('device.deviceId'), value: status.device_id ? String(status.device_id) : '—' },
    { label: t('device.userId'), value: status.user_id ? String(status.user_id) : '—' },
    { label: t('device.peerId'), value: status.peer_id || identity.peerId || '—', copy: true },
    { label: t('device.virtualIp'), value: status.virtual_ip || '—', copy: true },
    { label: t('device.center'), value: identity.center ?? '—', copy: true },
    { label: t('device.capture'), value: status.capture_state || 'disabled' },
    { label: t('device.policy'), value: String(status.policy_revision ?? 0) },
    {
      label: t('device.credential'),
      value: remainingUntil(status.credential_expires_at, Date.now(), language),
    },
  ]

  return (
    <div className="page">
      <PageHeader
        eyebrow="Local identity"
        title={t('device.title')}
        description={t('device.description')}
        actions={
          <Button icon={<ReloadOutlined />} onClick={() => void onRefresh()}>
            {t('device.refresh')}
          </Button>
        }
      />
      <section className="panel">
        <div className="device-grid">
          {rows.map((row) => (
            <div className="device-stat" key={row.label}>
              <span className="kicker">{row.label}</span>
              {row.copy && row.value !== '—' ? (
                <CopyValue value={row.value} display={shortID(row.value, 26)} />
              ) : (
                <div className="device-stat__hint mono">{row.value}</div>
              )}
            </div>
          ))}
        </div>
      </section>
      <div className="notice">
        <span>{identity.deviceName}</span>
        <p>{t('bind.hint')}</p>
      </div>
    </div>
  )
}
