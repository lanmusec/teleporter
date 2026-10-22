import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Spin, Table } from 'antd'
import { api, enc } from '../api'
import AccessTag from '../components/AccessTag'
import CreateNetworkModal from '../components/CreateNetworkModal'
import PageHeader from '../components/PageHeader'
import SignalTopology from '../components/SignalTopology'
import type { AclRule, GwNode, Healthz, Network, Relay, Route } from '../types'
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
  const [networks, setNetworks] = useState<Network[]>([])
  const [nodes, setNodes] = useState<GwNode[]>([])
  const [relays, setRelays] = useState<Relay[]>([])
  const [routeCount, setRouteCount] = useState(0)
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
          const [nd, rt, ac, pd] = await Promise.all([
            api<{ nodes: GwNode[] }>(`/v1/networks/${enc(n.id)}/nodes`),
            api<{ routes: Route[] }>(`/v1/networks/${enc(n.id)}/routes`),
            api<{ rules: AclRule[] }>(`/v1/networks/${enc(n.id)}/acl`),
            api<{ pending: { peer_id: string }[] }>(`/v1/networks/${enc(n.id)}/pending`),
          ])
          return {
            nodes: nd.nodes ?? [],
            routes: rt.routes ?? [],
            rules: ac.rules ?? [],
            pending: pd.pending ?? [],
          }
        }),
      )
      setNodes(agg.flatMap((a) => a.nodes))
      setRouteCount(agg.reduce((s, a) => s + a.routes.length, 0))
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

  return (
    <div className="page">
      <PageHeader
        hero
        eyebrow="Control plane / private fabric"
        title="私有网络，清晰可见。"
        description="组网、网关与中继的实时状态。创建组网、签发令牌，或进入某个网络查看路由与 ACL。"
        actions={
          <Button type="primary" onClick={() => setCreateOpen(true)}>
            创建组网
          </Button>
        }
      />

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}

      <Spin spinning={loading} tip="同步控制面状态…">
        <section className="topology-panel">
          <div className="topology-panel__head">
            <div>
              <div className="eyebrow">Signal path</div>
              <div className="panel-note">
                {networks.length === 0
                  ? '还没有组网。先创建网络，再为网关签发入网令牌。'
                  : `${networks.length} 个组网 · ${nodes.length} 个网关 · ${relays.length} 个中继`}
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
          <Metric label="组网 / networks" value={networks.length} note="你当前可见的组网" />
          <Metric
            label="在线网关 / gateways"
            value={online}
            suffix={`/ ${nodes.length}`}
            note="最近心跳 ≤ 60s"
          />
          <Metric
            label="中继 / relays"
            value={onlineRelays}
            suffix={`/ ${relays.length}`}
            note="Circuit Relay v2"
          />
          <Metric
            label="待上线 / pending"
            value={pendingCount}
            note="已入网，尚未注册"
            warn={pendingCount > 0}
          />
          <Metric
            label="待重启 / restart"
            value={restartPending}
            note="配置已下发，等待重启"
            warn={restartPending > 0}
          />
          <Metric
            label="路由 / routes"
            value={routeCount}
            note={`${aclCount} 条 ACL 规则`}
          />
        </div>

        <div className="split-grid">
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">控制面状态</h2>
                <p className="panel-note">tcenter 是唯一的控制路径；所有组网从这里下发。</p>
              </div>
            </div>
            <div className="panel-body">
              <div className="status-rows">
                <div className="status-row">
                  <span className="status-row__label">Control</span>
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
                  <span className="status-row__label">Revision</span>
                  <span className="status-row__value mono">{health?.revision ?? '—'}</span>
                </div>
                <div className="status-row">
                  <span className="status-row__label">Version</span>
                  <span className="status-row__value mono">{health?.version ?? '—'}</span>
                </div>
                <div className="status-row">
                  <span className="status-row__label">Isolation</span>
                  <span className="status-row__value">单租户 · 网络之间不可路由</span>
                </div>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">常用操作</h2>
                <p className="panel-note">当前账号可执行的下一步。</p>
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
                  <span>创建组网</span>
                  <span>＋</span>
                </button>
                <Link className="quick-link" to="/networks">
                  <span>组网列表</span>
                  <span>→</span>
                </Link>
                <Link className="quick-link" to="/tokens">
                  <span>签发入网令牌</span>
                  <span>→</span>
                </Link>
                <Link className="quick-link" to="/relays">
                  <span>查看中继状态</span>
                  <span>→</span>
                </Link>
              </div>
            </div>
          </section>
        </div>

        <section className="panel">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">组网一览</h2>
              <p className="panel-note">按你的访问权限显示。只读成员不能修改网络资源。</p>
            </div>
            <Link to="/networks" className="quick-link" style={{ padding: 0 }}>
              <span className="eyebrow">全部组网</span>
              <span>→</span>
            </Link>
          </div>
          <div className="panel-body panel-body--flush">
            {networks.length === 0 ? (
              <div className="empty-state">
                <strong>还没有组网</strong>
                <span>创建第一个组网，再签发入网令牌，让网关接入这条私有通路。</span>
                <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
                  创建组网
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
                    title: 'ID',
                    dataIndex: 'id',
                    render: (v: string) => <span className="mono">{v}</span>,
                  },
                  { title: '名称', dataIndex: 'name' },
                  {
                    title: '所有者',
                    key: 'owner',
                    render: (_, r) => <span className="kicker">{ownerText(r)}</span>,
                  },
                  {
                    title: '我的权限',
                    key: 'access',
                    render: (_, r) => <AccessTag access={r.access} />,
                  },
                  {
                    title: '网关',
                    dataIndex: 'nodes',
                    render: (v: number) => <span className="mono">{v}</span>,
                  },
                  {
                    title: '创建时间',
                    dataIndex: 'created_at',
                    render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
                  },
                  {
                    title: '',
                    key: 'ops',
                    align: 'right',
                    render: (_, r) => (
                      <Link to={`/networks/${enc(r.id)}`} className="quick-link" style={{ padding: 0 }}>
                        <span>查看</span>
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
