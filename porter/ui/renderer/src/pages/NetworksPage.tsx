import { Tag } from 'antd'
import { CloudServerOutlined, ShareAltOutlined } from '@ant-design/icons'
import { PageHeader } from '../components'
import { shortID } from '../format'
import { useI18n } from '../i18n'
import type { EngineStatus, GatewayView, NetworkView } from '../../../src/shared/types'

export default function NetworksPage({ status }: { status: EngineStatus }) {
  const { t } = useI18n()
  const networks = status.networks ?? []
  const gateways = status.gateways ?? []
  const byNetwork = new Map<number, GatewayView[]>()
  for (const g of gateways) {
    const list = byNetwork.get(g.network_uid) ?? []
    list.push(g)
    byNetwork.set(g.network_uid, list)
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="Membership / gateways"
        title={t('networks.title')}
        description={t('networks.description')}
      />
      {networks.length === 0 ? (
        <div className="empty-state">{t('networks.empty')}</div>
      ) : (
        <div className="network-grid">
          {networks.map((n) => (
            <NetworkCard key={n.uid} network={n} gateways={byNetwork.get(n.uid) ?? []} />
          ))}
        </div>
      )}
      <div className="notice">
        <span>{t('networks.routingTitle')}</span>
        <p>{t('networks.routingBody')}</p>
      </div>
    </div>
  )
}

function NetworkCard({ network, gateways }: { network: NetworkView; gateways: GatewayView[] }) {
  const { t } = useI18n()
  return (
    <section className="panel network-card">
      <div className="network-card__head">
        <div className="network-card__icon">
          <CloudServerOutlined />
        </div>
        <div>
          <h2>{network.name || network.id}</h2>
          <span className="kicker">
            uid #{network.uid} · policy {network.policy_revision}
          </span>
        </div>
        <Tag color={gateways.length ? 'green' : 'default'}>
          {t('networks.egressCount', { count: gateways.length })}
        </Tag>
      </div>
      {gateways.length === 0 ? (
        <div className="empty-state empty-state--compact">{t('networks.noneOnline')}</div>
      ) : (
        <div className="gateway-list">
          {gateways.map((g) => (
            <div className="gateway-row gateway-row--compact" key={g.peer_id}>
              <div className="gateway-row__id">
                <ShareAltOutlined className="signal-icon" />
                <div>
                  <div className="mono">{shortID(g.peer_id, 18)}</div>
                  <span className="kicker">
                    {g.version || 'unknown'}
                    {g.latency_ms ? ` · ${g.latency_ms} ms` : ''}
                  </span>
                </div>
              </div>
              <div className="gateway-row__egress">
                {(g.egress_cidrs ?? []).map((c) => (
                  <Tag className="mono" key={c}>
                    {c}
                  </Tag>
                ))}
                {!(g.egress_cidrs ?? []).length && (
                  <span className="kicker">{t('networks.noEgress')}</span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
