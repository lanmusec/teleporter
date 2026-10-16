import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Alert, Breadcrumb, Button, Card, Popconfirm, Table, Tabs, Tag, Typography, message } from 'antd'
import { api, enc } from '../api'
import AddRuleModal from '../components/AddRuleModal'
import TrustModal from '../components/TrustModal'
import type { AclRule, GwNode, Route } from '../types'
import { relTime, shortId } from '../utils'

function TagList({ arr }: { arr?: string[] | null }) {
  if (!arr || arr.length === 0) return <span className="kicker">—</span>
  return (
    <>
      {arr.map((a) => (
        <Tag key={a} className="mono">
          {a}
        </Tag>
      ))}
    </>
  )
}

export default function NetworkDetail() {
  const { id = '' } = useParams()
  const [tab, setTab] = useState('nodes')
  const [nodes, setNodes] = useState<GwNode[]>([])
  const [routes, setRoutes] = useState<Route[]>([])
  const [rules, setRules] = useState<AclRule[]>([])
  const [err, setErr] = useState('')
  const [trustOpen, setTrustOpen] = useState(false)
  const [addOpen, setAddOpen] = useState(false)

  const load = useCallback(async () => {
    try {
      const [nd, rt, ac] = await Promise.all([
        api<{ nodes: GwNode[] }>(`/v1/networks/${enc(id)}/nodes`),
        api<{ routes: Route[] }>(`/v1/networks/${enc(id)}/routes`),
        api<{ rules: AclRule[] }>(`/v1/networks/${enc(id)}/acl`),
      ])
      setNodes(nd.nodes ?? [])
      setRoutes(rt.routes ?? [])
      setRules(ac.rules ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    }
  }, [id])

  useEffect(() => {
    void load()
  }, [load])

  const delRule = async (rid: number) => {
    try {
      await api(`/v1/networks/${enc(id)}/acl/${rid}`, { method: 'DELETE' })
      message.success(`已删除规则 #${rid}`)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const nodesTable = (
    <Table<GwNode>
      rowKey="peer_id"
      size="small"
      pagination={false}
      dataSource={nodes}
      locale={{
        emptyText: (
          <div className="kicker">
            该组网暂无网关注册（网关配置 network: {id} 后启动即出现）
          </div>
        ),
      }}
      columns={[
        {
          title: '网关 PeerID',
          dataIndex: 'peer_id',
          render: (v: string) => (
            <Typography.Text className="mono" copyable={{ text: v, tooltips: ['复制', '已复制'] }}>
              {shortId(v, 18)}
            </Typography.Text>
          ),
        },
        {
          title: '可达网段',
          dataIndex: 'reachable_subnets',
          render: (v: string[] | null) => <TagList arr={v} />,
        },
        {
          title: '虚拟段',
          dataIndex: 'vnets',
          render: (v: GwNode['vnets']) => <TagList arr={(v ?? []).map((x) => x.vnet_cidr)} />,
        },
        {
          title: '监听地址',
          dataIndex: 'addrs',
          render: (v: string[] | null) => <TagList arr={v} />,
        },
        {
          title: '中继',
          dataIndex: 'relay_addrs',
          render: (v: string[] | null) =>
            v && v.length ? <Tag>已预留</Tag> : <span className="kicker">—</span>,
        },
        {
          title: '版本 / 最近心跳',
          key: 'hb',
          render: (_, r) => (
            <span className="kicker">
              {r.version} · {relTime(r.last_seen)}
            </span>
          ),
        },
      ]}
    />
  )

  const routesTable = (
    <Table<Route>
      rowKey="vnet_cidr"
      size="small"
      pagination={false}
      dataSource={routes}
      locale={{ emptyText: <div className="kicker">暂无路由</div> }}
      columns={[
        {
          title: '虚拟段（路由目标）',
          dataIndex: 'vnet_cidr',
          render: (v: string) => <Tag className="mono">{v}</Tag>,
        },
        {
          title: '真实网段',
          dataIndex: 'real_subnet',
          render: (v: string) => <span className="mono">{v}</span>,
        },
        {
          title: '归属网关',
          dataIndex: 'peer_id',
          render: (v: string) => <span className="mono">{shortId(v, 18)}</span>,
        },
      ]}
    />
  )

  const aclTable = (
    <>
      <Table<AclRule>
        rowKey="id"
        size="small"
        pagination={false}
        dataSource={rules}
        locale={{
          emptyText: (
            <div className="kicker">
              该组网无 ACL 规则 —— <b>默认拒绝</b>，未授权的跨网流量会被网关丢弃
            </div>
          ),
        }}
        columns={[
          { title: '#', dataIndex: 'id', render: (v: number) => <span className="mono">{v}</span> },
          {
            title: '源虚拟段',
            dataIndex: 'source_vnet',
            render: (v: string) => <Tag className="mono">{v}</Tag>,
          },
          {
            title: '目标虚拟段',
            dataIndex: 'dest_vnet',
            render: (v: string) => <Tag className="mono">{v}</Tag>,
          },
          { title: '协议', dataIndex: 'protocol' },
          {
            title: '端口',
            dataIndex: 'ports',
            render: (v: string) => (v ? <span className="mono">{v}</span> : <span className="kicker">any</span>),
          },
          {
            title: '',
            key: 'ops',
            align: 'right',
            render: (_, r) => (
              <Popconfirm
                title={`删除规则 #${r.id}？`}
                okText="删除"
                cancelText="取消"
                onConfirm={() => void delRule(r.id)}
              >
                <Button type="link" size="small" danger>
                  删除
                </Button>
              </Popconfirm>
            ),
          },
        ]}
      />
      <div style={{ display: 'flex', gap: 8, paddingTop: 12, alignItems: 'center' }}>
        <Button onClick={() => setTrustOpen(true)}>一键互信（生成双向规则）</Button>
        <Button type="primary" onClick={() => setAddOpen(true)}>
          新增规则
        </Button>
        <span className="kicker">支持通配符 *（如 * → * any 全网互信）</span>
      </div>
    </>
  )

  return (
    <>
      <Breadcrumb
        style={{ marginBottom: 10 }}
        items={[{ title: <Link to="/networks">组网</Link> }, { title: id }]}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card size="small">
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            { key: 'nodes', label: '网关', children: nodesTable },
            { key: 'routes', label: '路由', children: routesTable },
            { key: 'acl', label: 'ACL 规则', children: aclTable },
          ]}
        />
      </Card>

      <TrustModal
        network={id}
        vnetOptions={routes.map((r) => r.vnet_cidr)}
        open={trustOpen}
        onClose={() => setTrustOpen(false)}
        onDone={() => void load()}
      />
      <AddRuleModal network={id} open={addOpen} onClose={() => setAddOpen(false)} onDone={() => void load()} />
    </>
  )
}
