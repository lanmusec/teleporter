import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Spin, Table, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import AccessTag from '../components/AccessTag'
import CreateNetworkModal from '../components/CreateNetworkModal'
import PageHeader from '../components/PageHeader'
import SignalTopology from '../components/SignalTopology'
import type { GwNode, Healthz, Network, ProxyRule, Relay } from '../types'
import { fmtTime, isOnline } from '../utils'

function ownerText(n: Network): string {
  if (n.owner_username) return n.owner_username
  if (n.owner_user_id) return `#${n.owner_user_id}`
  return '—'
}

function Metric({
  label,
  value,
  suffix,
  note,
  warn = false,
}: {
  label: string
  value: number | string
  suffix?: string
  note?: string
  warn?: boolean
}) {
  return (
    <div className="metric">
      <div className="metric__label">{label}</div>
      <div className={`metric__value${warn ? ' is-warn' : ''}`}>
        {value}
        {suffix && <small> {suffix}</small>}
      </div>
      {note && <div className="metric__note">{note}</div>}
    </div>
  )
}

export default function Overview() {
  const { t } = useTranslation()
  const [networks, setNetworks] = useState<Network[]>([])
  const [nodes, setNodes] = useState<GwNode[]>([])
  const [relays, setRelays] = useState<Relay[]>([])
  const [aclCount, setAclCount] = useState(0)
  const [pendingCount, setPendingCount] = useState(0)
  const [health, setHealth] = useState<Healthz | null>(null)
  const [err, setErr] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [nets, hz, rl] = await Promise.all([
        api<{ networks: Network[] }>('/v1/networks'),
        api<Healthz>('/v1/healthz'),
        api<{ relays: Relay[] }>('/v1/relays'),
      ])
      const list = nets.networks ?? []
      setNetworks(list)
      setHealth(hz)
      setRelays(rl.relays ?? [])
      const agg = await Promise.all(
        list.map(async (n) => {
          const [nd, ac, pd] = await Promise.all([
            api<{ nodes: GwNode[] }>(`/v1/networks/${enc(n.id)}/nodes`),
            api<{ rules: ProxyRule[] }>(`/v1/networks/${enc(n.id)}/proxy-acl`),
            api<{ pending: { peer_id: string }[] }>(`/v1/networks/${enc(n.id)}/pending`),
          ])
          return {
            nodes: nd.nodes ?? [],
            rules: ac.rules ?? [],
            pending: pd.pending ?? [],
          }
        }),
      )
      setNodes(agg.flatMap((a) => a.nodes))
      setAclCount(agg.reduce((s, a) => s + a.rules.length, 0))
      setPendingCount(agg.reduce((s, a) => s + a.pending.length, 0))
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const online = nodes.filter((n) => isOnline(n.last_seen)).length
  const restartPending = nodes.filter((n) => n.restart_pending).length
  const onlineRelays = relays.filter((r) => isOnline(r.last_seen)).length
  // 网关 --registry 与 PC 客户端“中心接入点”均使用 enroll 端点 + /p2p/<peer-id>。
  const peerID = health?.peer_id ?? ''
  const accessAddrs = peerID
    ? (health?.enroll_endpoints ?? []).map((ep) => `${ep.replace(/\/+$/, '')}/p2p/${peerID}`)
    : []

  return (
    <div className="page">
      <PageHeader
        hero
        eyebrow={t('eyebrow.overview')}
        title={t('overview.title')}
        description={t('overview.description')}
        actions={
          <Button type="primary" onClick={() => setCreateOpen(true)}>
            {t('overview.createNetwork')}
          </Button>
        }
      />

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}

      <Spin spinning={loading} tip={t('overview.syncing')}>
        <section className="topology-panel">
          <div className="topology-panel__head">
            <div>
              <div className="eyebrow">{t('eyebrow.signalPath')}</div>
              <div className="panel-note">
                {networks.length === 0
                  ? t('overview.noNetworksHint')
                  : t('overview.summary', {
                      networks: networks.length,
                      gateways: nodes.length,
                      relays: relays.length,
                    })}
              </div>
            </div>
            <span className={`status-pill ${networks.length > 0 ? 'is-ok' : 'is-warn'}`}>
              <span className="status-pill__dot" />
              {networks.length > 0 ? 'live path' : 'idle'}
            </span>
          </div>
          <SignalTopology
            networks={networks.length}
            onlineGateways={online}
            totalGateways={nodes.length}
            onlineRelays={onlineRelays}
            totalRelays={relays.length}
            pending={pendingCount}
            peerId={health?.peer_id}
          />
        </section>

        <div className="metric-grid">
          <Metric
            label={t('overview.networksLabel')}
            value={networks.length}
            note={t('overview.networksNote')}
          />
          <Metric
            label={t('overview.onlineGatewaysLabel')}
            value={online}
            suffix={`/ ${nodes.length}`}
            note={t('overview.onlineGatewaysNote')}
          />
          <Metric
            label={t('overview.relaysLabel')}
            value={onlineRelays}
            suffix={`/ ${relays.length}`}
            note="Circuit Relay v2"
          />
          <Metric
            label={t('overview.pendingLabel')}
            value={pendingCount}
            note={t('overview.pendingNote')}
            warn={pendingCount > 0}
          />
          <Metric
            label={t('overview.restartLabel')}
            value={restartPending}
            note={t('overview.restartNote')}
            warn={restartPending > 0}
          />
          <Metric
            label={t('overview.aclLabel')}
            value={aclCount}
            note={t('overview.aclNote')}
          />
        </div>

        <div className="split-grid">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">{t('overview.controlPanelTitle')}</h2>
                <p className="panel-note">{t('overview.controlPanelNote')}</p>
              </div>
            </div>
            <div className="panel-body">
              <div className="status-rows">
                <div className="status-row">
                  <span className="status-row__label">tcenter</span>
                  <span className="status-row__value">
                    {health ? (
                      <span className="status-pill is-ok">
                        <span className="status-pill__dot" /> healthy
                      </span>
                    ) : (
                      <span className="status-pill is-warn">
                        <span className="status-pill__dot" /> unreachable
                      </span>
                    )}
                  </span>
                </div>
                <div className="status-row">
                  <span className="status-row__label">Peer ID</span>
                  <span className="status-row__value mono">{health?.peer_id ?? '—'}</span>
                </div>
                <div className="status-row">
                  <span className="status-row__label">{t('overview.accessLabel')}</span>
                  <span className="status-row__value status-row__value--wrap">
                    {accessAddrs.length > 0 ? (
                      <span className="access-addrs">
                        {accessAddrs.map((addr) => (
                          <Typography.Text
                            key={addr}
                            className="mono"
                            copyable={{ text: addr, tooltips: [t('common.copy'), t('common.copied')] }}
                          >
                            {addr}
                          </Typography.Text>
                        ))}
                      </span>
                    ) : (
                      <span className="kicker">{t('overview.accessUnset')}</span>
                    )}
                  </span>
                </div>
                <div className="status-row">
                  <span className="status-row__label">Revision</span>
                  <span className="status-row__value mono">{health?.revision ?? '—'}</span>
                </div>
                <div className="status-row">
                  <span className="status-row__label">Version</span>
                  <span className="status-row__value mono">{health?.version ?? '—'}</span>
                </div>
                <div className="status-row">
                  <span className="status-row__label">Isolation</span>
                  <span className="status-row__value">{t('overview.isolation')}</span>
                </div>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">{t('overview.quickTitle')}</h2>
                <p className="panel-note">{t('overview.quickNote')}</p>
              </div>
            </div>
            <div className="panel-body">
              <div className="quick-links">
                <button
                  type="button"
                  className="quick-link"
                  onClick={() => setCreateOpen(true)}
                  style={{ border: 0, background: 'transparent', cursor: 'pointer', width: '100%' }}
                >
                  <span>{t('overview.quickCreate')}</span>
                  <span>＋</span>
                </button>
                <Link className="quick-link" to="/networks">
                  <span>{t('overview.quickNetworks')}</span>
                  <span>→</span>
                </Link>
                <Link className="quick-link" to="/tokens">
                  <span>{t('overview.quickTokens')}</span>
                  <span>→</span>
                </Link>
                <Link className="quick-link" to="/relays">
                  <span>{t('overview.quickRelays')}</span>
                  <span>→</span>
                </Link>
              </div>
            </div>
          </section>
        </div>

        <section className="panel">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">{t('overview.networksOverviewTitle')}</h2>
              <p className="panel-note">{t('overview.networksOverviewNote')}</p>
            </div>
            <Link to="/networks" className="quick-link" style={{ padding: 0 }}>
              <span className="eyebrow">{t('overview.allNetworks')}</span>
              <span>→</span>
            </Link>
          </div>
          <div className="panel-body panel-body--flush">
            {networks.length === 0 ? (
              <div className="empty-state">
                <strong>{t('overview.emptyTitle')}</strong>
                <span>{t('overview.emptyDesc')}</span>
                <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
                  {t('overview.createNetwork')}
                </Button>
              </div>
            ) : (
              <Table<Network>
                scroll={{ x: 760 }}
                rowKey="id"
                size="small"
                pagination={false}
                dataSource={networks}
                columns={[
                  {
                    title: t('common.id'),
                    dataIndex: 'id',
                    render: (v: string) => <span className="mono">{v}</span>,
                  },
                  { title: t('common.name'), dataIndex: 'name' },
                  {
                    title: t('common.owner'),
                    key: 'owner',
                    render: (_, r) => <span className="kicker">{ownerText(r)}</span>,
                  },
                  {
                    title: t('common.myAccess'),
                    key: 'access',
                    render: (_, r) => <AccessTag access={r.access} />,
                  },
                  {
                    title: t('common.gateways'),
                    dataIndex: 'nodes',
                    render: (v: number) => <span className="mono">{v}</span>,
                  },
                  {
                    title: t('common.createdAt'),
                    dataIndex: 'created_at',
                    render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
                  },
                  {
                    title: '',
                    key: 'ops',
                    align: 'right',
                    render: (_, r) => (
                      <Link to={`/networks/${enc(r.id)}`} className="quick-link" style={{ padding: 0 }}>
                        <span>{t('common.view')}</span>
                        <span>→</span>
                      </Link>
                    ),
                  },
                ]}
              />
            )}
          </div>
        </section>
      </Spin>

      <CreateNetworkModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={() => void load()}
      />
    </div>
  )
}
