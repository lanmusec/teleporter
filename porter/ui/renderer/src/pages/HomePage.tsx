import { Button, Tag } from 'antd'
import {
  ApiOutlined,
  CloudServerOutlined,
  DisconnectOutlined,
  LinkOutlined,
  ReloadOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons'
import { CopyValue, PageHeader, StatusPill } from '../components'
import { bytes, expiry, shortID } from '../format'
import { systemProxyStatusText } from '../../../src/shared/system-proxy'
import type { EngineStatus, SystemProxyState } from '../../../src/shared/types'

interface Props {
  status: EngineStatus
  systemProxy: SystemProxyState
  traffic: { up: number; down: number; rateUp: number; rateDown: number }
  onConnect: () => Promise<void>
  onDisconnect: () => Promise<void>
  onRefresh: () => Promise<void>
}

export default function HomePage({
  status,
  systemProxy,
  traffic,
  onConnect,
  onDisconnect,
  onRefresh,
}: Props) {
  const online = status.state === 'online'
  const networks = status.networks ?? []
  const gateways = status.gateways ?? []
  const busy = status.state === 'connecting' || status.state === 'enrolling'

  return (
    <div className="page">
      <PageHeader
        eyebrow="Connection home"
        title={online ? '信号在线。' : '等待连接。'}
        description={
          online
            ? '本地应用通过 SOCKS5 或 HTTP 代理进入远端网络；数据面直连网关，必要时自动经 trelay 兜底。'
            : '绑定后引擎会自动续签凭据并启动本地代理。'
        }
        actions={
          <>
            <StatusPill state={status.state} />
            {online ? (
              <Button icon={<DisconnectOutlined />} onClick={() => void onDisconnect()}>
                断开
              </Button>
            ) : (
              <Button type="primary" loading={busy} icon={<LinkOutlined />} onClick={() => void onConnect()}>
                连接
              </Button>
            )}
            <Button icon={<ReloadOutlined />} onClick={() => void onRefresh()}>
              刷新凭据
            </Button>
          </>
        }
      />

      {status.last_error && (
        <div className="notice notice--warn">
          <span>最近错误</span>
          <p>{status.last_error}</p>
        </div>
      )}

      <section className="home-hero">
        <div className="home-hero__proxy">
          <div className="eyebrow">Local proxies</div>
          {status.socks_addr ? (
            <>
              <div className="proxy-address">
                <span className="kicker">SOCKS5</span>
                <CopyValue value={status.socks_addr} label="复制地址" />
              </div>
              {status.http_addr && (
                <div className="proxy-address">
                  <span className="kicker">HTTP / CONNECT</span>
                  <CopyValue value={status.http_addr} label="复制地址" />
                </div>
              )}
            </>
          ) : (
            <div className="home-hero__empty">未启动</div>
          )}
          <p className="kicker">
            浏览器或系统代理填写对应地址；UDP ASSOCIATE 由设置控制。
            {systemProxy.desired && ` 系统代理：${systemProxyStatusText(systemProxy)}。`}
          </p>
        </div>
        <div className="home-hero__signal" aria-hidden="true">
          <svg viewBox="0 0 220 80">
            <path d="M8 56h44l22-34 26 46 26-34 30 22h56" fill="none" stroke="#0B6B5F" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
            <circle cx="208" cy="56" r="7" fill={online ? '#0B6B5F' : '#B26A00'} />
          </svg>
          <div className="kicker">{online ? 'direct / relay healthy' : 'standby'}</div>
        </div>
      </section>

      <div className="metric-grid">
        <article className="metric-card">
          <CloudServerOutlined />
          <div className="metric-card__label">网络</div>
          <div className="metric-card__value">{networks.length}</div>
          <div className="kicker">{networks.map((n) => n.name || n.id).join(' · ') || '—'}</div>
        </article>
        <article className="metric-card">
          <ApiOutlined />
          <div className="metric-card__label">出口网关</div>
          <div className="metric-card__value">{gateways.length}</div>
          <div className="kicker">{gateways.length ? `首选 ${shortID(gateways[0].peer_id, 10)}` : '—'}</div>
        </article>
        <article className="metric-card">
          <ThunderboltOutlined />
          <div className="metric-card__label">上行 / 下行</div>
          <div className="metric-card__value metric-card__value--sm">
            {bytes(traffic.up)} <span>/</span> {bytes(traffic.down)}
          </div>
          <div className="kicker">
            ↑ {bytes(traffic.rateUp)}/s · ↓ {bytes(traffic.rateDown)}/s
          </div>
        </article>
        <article className="metric-card">
          <div className={`credential-dot${online ? ' is-ok' : ''}`} />
          <div className="metric-card__label">设备凭据</div>
          <div className="metric-card__value metric-card__value--sm">{expiry(status.credential_expires_at)}</div>
          <div className="kicker">到期前由设备密钥自动续签</div>
        </article>
      </div>

      <section className="panel">
        <div className="panel-head">
          <div>
            <div className="eyebrow">Gateway directory</div>
            <h2>可用出口</h2>
          </div>
        </div>
        {gateways.length === 0 ? (
          <div className="empty-state">
            暂无网关。请让管理员在控制台完成网关注册并配置代理 ACL。
          </div>
        ) : (
          <div className="gateway-list">
            {gateways.map((g) => (
              <div className="gateway-row" key={g.peer_id}>
                <div className="gateway-row__id">
                  <span className="signal-dot" />
                  <div>
                    <div className="mono">{shortID(g.peer_id, 20)}</div>
                    <span className="kicker">
                      network #{g.network_uid} · {g.version || 'unknown'}
                    </span>
                  </div>
                </div>
                <div className="gateway-row__egress">
                  {(g.egress_cidrs ?? []).length ? (
                    (g.egress_cidrs ?? []).map((c) => (
                      <Tag className="mono" key={c}>
                        {c}
                      </Tag>
                    ))
                  ) : (
                    <span className="kicker">无出口声明</span>
                  )}
                </div>
                <span className="kicker">
                  {(g.relay_addrs ?? []).length ? '中继已预留' : '直连'}
                  {g.latency_ms ? ` · ${g.latency_ms} ms` : ''}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="notice">
        <span>使用边界</span>
        <p>
          v1 支持 SOCKS5 与 HTTP/HTTPS（系统代理）应用。RDP、SMB、VNC、SSH 等不能设置代理的应用暂不可用；
          本地端口转发属于 v2。
        </p>
      </div>
    </div>
  )
}
