import { Tag } from 'antd'
import { CloudServerOutlined, ShareAltOutlined } from '@ant-design/icons'
import { PageHeader } from '../components'
import { shortID } from '../format'
import { useI18n } from '../i18n'
import type { EngineStatus, GatewayView, NetworkView, RouteView } from '../../../src/shared/types'

export default function NetworksPage({ status }: { status: EngineStatus }) {
  const { t } = useI18n()
  const networks = status.networks ?? []
  const routes = status.routes ?? []
  const gateways = status.gateways ?? []

  return (
    <div className="page">
      <PageHeader eyebrow="Membership / routes" title={t('networks.title')} description={t('networks.description')} />
      {networks.length === 0 ? (
        <div className="empty-state">{t('networks.empty')}</div>
      ) : (
        <div className="network-grid">
          {networks.map((network) => (
            <NetworkCard
              key={network.uid}
              network={network}
              routes={routes.filter((r) => r.network_uid === network.uid)}
              gateways={gateways.filter((g) => g.network_uid === network.uid)}
            />
          ))}
        </div>
      )}
      <div className="notice">
        <span>{t('home.noDefaultRoute')}</span>
        <p>{t('networks.description')}</p>
      </div>
    </div>
  )
}

function NetworkCard({
  network,
  routes,
  gateways,
}: {
  network: NetworkView
  routes: RouteView[]
  gateways: GatewayView[]
}) {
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
            uid #{network.uid} · {t('networks.policy', { revision: network.policy_revision })}
          </span>
        </div>
        <Tag color={routes.length ? 'green' : 'default'}>{routes.length}</Tag>
      </div>
      {routes.length === 0 ? (
        <div className="empty-state empty-state--compact">{t('home.routesEmpty')}</div>
      ) : (
        <div className="gateway-list">
          {routes.map((route) => (
            <div className="gateway-row gateway-row--compact" key={route.virtual_prefix}>
              <div className="gateway-row__id">
                <ShareAltOutlined className="signal-icon" />
                <div>
                  <div className="mono">{route.virtual_prefix}</div>
                  <span className="kicker">
                    {route.relay_addrs?.length ? t('networks.relay') : t('networks.noRelay')}
                  </span>
                </div>
              </div>
              <div className="gateway-row__egress">
                <Tag className={route.gateway_display_name ? undefined : 'mono'}>
                  {t('networks.gateway')}{' '}
                  {route.gateway_display_name ||
                    (route.gateway_peer ? shortID(route.gateway_peer, 14) : t('common.none'))}
                </Tag>
              </div>
            </div>
          ))}
        </div>
      )}
      {gateways.length > 0 && (
        <div className="kicker">
          {gateways.map((g) => g.display_name || shortID(g.peer_id, 14)).join(' · ')}
        </div>
      )}
    </section>
  )
}
