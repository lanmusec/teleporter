import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Alert, Breadcrumb, Button, Popconfirm, Space, Table, Tabs, Tag, Typography, message } from 'antd'
import { api, enc } from '../api'
import { canWriteNetwork } from '../auth-utils'
import AccessTag from '../components/AccessTag'
import PageHeader from '../components/PageHeader'
import AddRuleModal from '../components/AddRuleModal'
import EnrollCommandModal from '../components/EnrollCommandModal'
import NetworkConfigForm from '../components/NetworkConfigForm'
import NetworkMembers from '../components/NetworkMembers'
import NodeConfigDrawer from '../components/NodeConfigDrawer'
import TrustModal from '../components/TrustModal'
import type { AclRule, GwNode, KnownPeer, Network, NetworkAccess, Route } from '../types'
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

function ConfigRevisionCell({ n }: { n: GwNode }) {
  const applied = n.applied_config_revision ?? 0
  const current = n.config_revision ?? 0
  let tag
  if (n.restart_pending) tag = <Tag color="orange">待重启</Tag>
  else if (applied === 0) tag = <Tag>未上报</Tag>
  else if (applied < current) tag = <Tag color="gold">待应用</Tag>
  else tag = <Tag color="green">最新</Tag>
  return (
    <>
      <span className="kicker">
        {applied === 0 ? '—' : applied}/{current}
      </span>{' '}
      {tag}
    </>
  )
}

function ownerText(n: Network | null): string {
  if (!n) return '—'
  if (n.owner_username) return n.owner_username
  if (n.owner_user_id) return `#${n.owner_user_id}`
  return '—'
}

export default function NetworkDetail() {
  const { id = '' } = useParams()
  const [network, setNetwork] = useState<Network | null>(null)
  const writable = canWriteNetwork(network)
  const [tab, setTab] = useState('nodes')
  const [nodes, setNodes] = useState<GwNode[]>([])
  const [routes, setRoutes] = useState<Route[]>([])
  const [rules, setRules] = useState<AclRule[]>([])
  const [pending, setPending] = useState<KnownPeer[]>([])
  const [err, setErr] = useState('')
  const [trustOpen, setTrustOpen] = useState(false)
  const [addOpen, setAddOpen] = useState(false)
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [drawerNode, setDrawerNode] = useState<GwNode | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [detail, nd, rt, ac, pd] = await Promise.all([
        api<{ network: Network; access: NetworkAccess }>(`/v1/networks/${enc(id)}`),
        api<{ nodes: GwNode[] }>(`/v1/networks/${enc(id)}/nodes`),
        api<{ routes: Route[] }>(`/v1/networks/${enc(id)}/routes`),
        api<{ rules: AclRule[] }>(`/v1/networks/${enc(id)}/acl`),
        api<{ pending: KnownPeer[] }>(`/v1/networks/${enc(id)}/pending`),
      ])
      setNetwork({ ...detail.network, access: detail.access ?? detail.network.access })
      setNodes(nd.nodes ?? [])
      setRoutes(rt.routes ?? [])
      setRules(ac.rules ?? [])
      setPending(pd.pending ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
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

  const revoke = async (peerID: string) => {
    try {
      await api(`/v1/networks/${enc(id)}/nodes/${enc(peerID)}/revoke`, { method: 'POST' })
      message.success('已吊销（再入网须新令牌）')
      if (drawerNode?.peer_id === peerID) setDrawerNode(null)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const nodesTable = (
    <>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 8,
          marginBottom: 8,
        }}
      >
        <span className="kicker">
          签发一次性令牌并复制安装命令；网关离线包目录内执行即可入网
          {!writable && '（只读成员）'}
        </span>
        {writable && (
          <Button type="primary" size="small" onClick={() => setEnrollOpen(true)}>
            添加网关
          </Button>
        )}
      </div>
      <Table<GwNode>
        scroll={{ x: 760 }}
        rowKey="peer_id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={nodes}
        locale={{
          emptyText: <div className="kicker">该组网暂无网关注册（网关配置 enroll_token 后启动即出现）</div>,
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
            title: '配置版本',
            key: 'cfg',
            render: (_, r) => <ConfigRevisionCell n={r} />,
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
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, r: GwNode) => (
                    <>
                      <Button type="link" size="small" onClick={() => setDrawerNode(r)}>
                        配置
                      </Button>
                      <Popconfirm
                        title={`吊销 ${shortId(r.peer_id, 12)}？（删除节点与入网凭据，再入网须新令牌）`}
                        okText="吊销"
                        cancelText="取消"
                        onConfirm={() => void revoke(r.peer_id)}
                      >
                        <Button type="link" size="small" danger>
                          吊销
                        </Button>
                      </Popconfirm>
                    </>
                  ),
                },
              ]
            : []),
        ]}
      />
    </>
  )

  const routesTable = (
    <Table<Route>
      scroll={{ x: 760 }}
      rowKey="vnet_cidr"
      size="small"
      pagination={false}
      loading={loading}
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
        scroll={{ x: 760 }}
        rowKey="id"
        size="small"
        pagination={false}
        loading={loading}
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
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, r: AclRule) => (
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
              ]
            : []),
        ]}
      />
      {writable && (
        <div style={{ display: 'flex', gap: 8, paddingTop: 12, alignItems: 'center' }}>
          <Button onClick={() => setTrustOpen(true)}>一键互信（生成双向规则）</Button>
          <Button type="primary" onClick={() => setAddOpen(true)}>
            新增规则
          </Button>
          <span className="kicker">支持通配符 *（如 * → * any 全网互信）</span>
        </div>
      )}
    </>
  )

  const pendingTable = (
    <>
      <div className="kicker" style={{ marginBottom: 8 }}>
        已入网、未注册的节点：网关离线或尚未启动；租约过期后出现在此。
      </div>
      <Table<KnownPeer>
        scroll={{ x: 760 }}
        rowKey="peer_id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={pending}
        locale={{ emptyText: <div className="kicker">暂无待上线节点</div> }}
        columns={[
          {
            title: 'PeerID',
            dataIndex: 'peer_id',
            render: (v: string) => (
              <Typography.Text className="mono" copyable={{ text: v, tooltips: ['复制', '已复制'] }}>
                {shortId(v, 18)}
              </Typography.Text>
            ),
          },
          {
            title: '首次入网',
            dataIndex: 'first_enrolled_at',
            render: (v: string) => <span className="kicker">{relTime(v)}</span>,
          },
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, r: KnownPeer) => (
                    <Popconfirm
                      title={`吊销 ${shortId(r.peer_id, 12)}？（再入网须新令牌）`}
                      okText="吊销"
                      cancelText="取消"
                      onConfirm={() => void revoke(r.peer_id)}
                    >
                      <Button type="link" size="small" danger>
                        吊销
                      </Button>
                    </Popconfirm>
                  ),
                },
              ]
            : []),
        ]}
      />
    </>
  )

  return (
    <div className="page">
      <Breadcrumb
        style={{ marginBottom: 10 }}
        items={[{ title: <Link to="/networks">组网</Link> }, { title: id }]}
      />
      <PageHeader
        eyebrow="Network detail"
        title={network?.name || id}
        description={
          <>
            ID <span className="mono">{id}</span> · 所有者 {ownerText(network)}
          </>
        }
        actions={
          <Space wrap>
            <AccessTag access={network?.access} />
            {!writable && network && (
              <span className="access-tag access-tag--member">只读访问</span>
            )}
          </Space>
        }
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <section className="panel">
        <div className="panel-body">
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            { key: 'nodes', label: '网关', children: nodesTable },
            { key: 'routes', label: '路由', children: routesTable },
            { key: 'acl', label: 'ACL 规则', children: aclTable },
            { key: 'pending', label: '待上线', children: pendingTable },
            {
              key: 'config',
              label: '配置',
              children: <NetworkConfigForm network={id} readOnly={!writable} />,
            },
            {
              key: 'members',
              label: '成员',
              children: (
                <NetworkMembers
                  network={id}
                  writable={writable}
                  ownerUsername={network?.owner_username}
                />
              ),
            },
          ]}
        />
        </div>
      </section>

      {writable && (
        <>
          <TrustModal
            network={id}
            vnetOptions={routes.map((r) => r.vnet_cidr)}
            open={trustOpen}
            onClose={() => setTrustOpen(false)}
            onDone={() => void load()}
          />
          <AddRuleModal
            network={id}
            open={addOpen}
            onClose={() => setAddOpen(false)}
            onDone={() => void load()}
          />
          <EnrollCommandModal
            open={enrollOpen}
            network={id}
            onClose={() => setEnrollOpen(false)}
            onCreated={() => void load()}
          />
          <NodeConfigDrawer
            network={id}
            node={drawerNode}
            open={drawerNode !== null}
            onClose={() => setDrawerNode(null)}
            onSaved={() => void load()}
          />
        </>
      )}
    </div>
  )
}
