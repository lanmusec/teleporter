import { Tag } from 'antd'
import { CloudServerOutlined, ShareAltOutlined } from '@ant-design/icons'
import { PageHeader } from '../components'
import { shortID } from '../format'
import type { EngineStatus, GatewayView, NetworkView } from '../../../src/shared/types'

export default function NetworksPage({ status }: { status: EngineStatus }) {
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
        title="网络与出口"
        description="你所在网络自动获得代理访问；网关只允许出口其声明的 CIDR，具体目标由网络 ACL 授权。"
      />
      {networks.length === 0 ? (
        <div className="empty-state">当前设备没有可见网络。请联系网络 owner 将你加入。</div>
      ) : (
        <div className="network-grid">
          {networks.map((n) => (
            <NetworkCard key={n.uid} network={n} gateways={byNetwork.get(n.uid) ?? []} />
          ))}
        </div>
      )}
      <div className="notice">
        <span>路由方式</span>
        <p>
          IP 目标按网关出口 CIDR 自动选择；域名目标使用设置中的首选网关。直连失败时自动尝试
          trelay 的 Circuit Relay 地址。
        </p>
      </div>
    </div>
  )
}

function NetworkCard({ network, gateways }: { network: NetworkView; gateways: GatewayView[] }) {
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
        <Tag color={gateways.length ? 'green' : 'default'}>{gateways.length} 个出口</Tag>
      </div>
      {gateways.length === 0 ? (
        <div className="empty-state empty-state--compact">该网络暂无在线代理网关</div>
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
                {!(g.egress_cidrs ?? []).length && <span className="kicker">无出口声明</span>}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
