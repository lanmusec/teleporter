import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Badge, Button, Card, Col, Row, Spin, Statistic, Table, Typography } from 'antd'
import { api, enc } from '../api'
import AccessTag from '../components/AccessTag'
import CreateNetworkModal from '../components/CreateNetworkModal'
import type { AclRule, GwNode, Healthz, Network, Route } from '../types'
import { fmtTime, isOnline } from '../utils'

function ownerText(n: Network): string {
  if (n.owner_username) return n.owner_username
  if (n.owner_user_id) return `#${n.owner_user_id}`
  return '—'
}

export default function Overview() {
  const [networks, setNetworks] = useState<Network[]>([])
  const [nodes, setNodes] = useState<GwNode[]>([])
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
      const [nets, hz] = await Promise.all([
        api<{ networks: Network[] }>('/v1/networks'),
        api<Healthz>('/v1/healthz'),
      ])
      const list = nets.networks ?? []
      setNetworks(list)
      setHealth(hz)
      const agg = await Promise.all(
        list.map(async (n) => {
          const [nd, rt, ac, pd] = await Promise.all([
            api<{ nodes: GwNode[] }>(`/v1/networks/${enc(n.id)}/nodes`),
            api<{ routes: Route[] }>(`/v1/networks/${enc(n.id)}/routes`),
            api<{ rules: AclRule[] }>(`/v1/networks/${enc(n.id)}/acl`),
            api<{ pending: { peer_id: string }[] }>(`/v1/networks/${enc(n.id)}/pending`),
          ])
          return { nodes: nd.nodes ?? [], routes: rt.routes ?? [], rules: ac.rules ?? [], pending: pd.pending ?? [] }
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

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        概览
      </Typography.Title>
      <Spin spinning={loading} tip="加载中…">
        {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}

        <Row gutter={[12, 12]} style={{ marginBottom: 16 }}>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="组网" value={networks.length} />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="在线网关" value={online} suffix={`/ ${nodes.length}`} />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic
                title="待上线节点"
                value={pendingCount}
                valueStyle={pendingCount > 0 ? { color: '#f79009' } : undefined}
              />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic
                title="待重启网关"
                value={restartPending}
                valueStyle={restartPending > 0 ? { color: '#f79009' } : undefined}
              />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="路由条目" value={routeCount} />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="ACL 规则" value={aclCount} />
            </Card>
          </Col>
        </Row>

        <Card
          size="small"
          title="控制面状态"
          style={{ marginBottom: 16 }}
          extra={
            health ? (
              <span>
                <Badge status="success" /> 健康（<code>/v1/healthz</code> ok）
                <span className="kicker" style={{ marginLeft: 12 }}>
                  revision {health.revision} · {health.version}
                </span>
              </span>
            ) : (
              <span className="kicker">不可达</span>
            )
          }
        >
          <span className="kicker">在线网关按最近心跳 ≤ 60s 计（对应租约 TTL）；组网详情显示精确心跳时间。</span>
        </Card>

        <Card
          size="small"
          title="组网一览"
          extra={
            <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
              创建组网
            </Button>
          }
        >
          <Table<Network>
            rowKey="id"
            size="small"
            pagination={false}
            dataSource={networks}
            columns={[
              { title: 'ID', dataIndex: 'id', render: (v: string) => <span className="mono">{v}</span> },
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
              { title: '网关数', dataIndex: 'nodes' },
              {
                title: '创建时间',
                dataIndex: 'created_at',
                render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
              },
              {
                title: '',
                key: 'ops',
                align: 'right',
                render: (_, r) => <Link to={`/networks/${enc(r.id)}`}>查看</Link>,
              },
            ]}
          />
        </Card>
      </Spin>

      <CreateNetworkModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={() => void load()}
      />
    </>
  )
}
