import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Alert, Breadcrumb, Button, Card, Input, Modal, Popconfirm, Table, Tabs, Tag, Typography, message } from 'antd'
import { api, enc } from '../api'
import AddRuleModal from '../components/AddRuleModal'
import EnrollCommandModal from '../components/EnrollCommandModal'
import NetworkConfigForm from '../components/NetworkConfigForm'
import NodeConfigDrawer from '../components/NodeConfigDrawer'
import TrustModal from '../components/TrustModal'
import type { AclRule, GwNode, KnownPeer, Route, VnetPool } from '../types'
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

// SegmentCard 展示与调整本网虚拟段（新段须包含现有虚拟段；非空网络只能扩不能挪）。
function SegmentCard({ network, pool, onChanged }: { network: string; pool: VnetPool | null; onChanged: () => void }) {
  const current = pool?.segments.find((s) => s.owner_id === network)?.cidr ?? ''
  const [open, setOpen] = useState(false)
  const [val, setVal] = useState('')
  const [busy, setBusy] = useState(false)

  const save = async () => {
    setBusy(true)
    try {
      await api(`/v1/networks/${enc(network)}/segment`, {
        method: 'PUT',
        body: JSON.stringify({ vnet_segment: val }),
      })
      message.success('虚拟段已调整')
      setOpen(false)
      onChanged()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div
      style={{
        marginBottom: 16,
        padding: '10px 12px',
        border: '1px solid #e4e7ec',
        borderRadius: 8,
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        flexWrap: 'wrap',
      }}
    >
      <span className="kicker">虚拟段</span>
      <Tag className="mono">{current || '—'}</Tag>
      <Button
        type="link"
        size="small"
        onClick={() => {
          setVal(current)
          setOpen(true)
        }}
      >
        调整
      </Button>
      {pool && (
        <span className="kicker">
          已用：{pool.segments.map((s) => `${s.owner_id} ${s.cidr}`).join('，') || '无'}；空闲：
          {pool.free.slice(0, 4).join('，')}
          {pool.free.length > 4 ? '…' : ''}
        </span>
      )}
      <Modal
        title="调整网络虚拟段"
        open={open}
        onCancel={() => setOpen(false)}
        onOk={() => void save()}
        okText="保存"
        confirmLoading={busy}
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 12 }}
          message="新段须包含本网全部现有虚拟段（非空网络只能扩不能挪），且与其它网络段不重叠。"
        />
        <Input className="mono" value={val} onChange={(e) => setVal(e.target.value)} placeholder="10.240.16.0/20" />
      </Modal>
    </div>
  )
}

export default function NetworkDetail() {
  const { id = '' } = useParams()
  const [tab, setTab] = useState('nodes')
  const [nodes, setNodes] = useState<GwNode[]>([])
  const [routes, setRoutes] = useState<Route[]>([])
  const [rules, setRules] = useState<AclRule[]>([])
  const [pending, setPending] = useState<KnownPeer[]>([])
  const [pool, setPool] = useState<VnetPool | null>(null)
  const [err, setErr] = useState('')
  const [trustOpen, setTrustOpen] = useState(false)
  const [addOpen, setAddOpen] = useState(false)
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [drawerNode, setDrawerNode] = useState<GwNode | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [nd, rt, ac, pd, vp] = await Promise.all([
        api<{ nodes: GwNode[] }>(`/v1/networks/${enc(id)}/nodes`),
        api<{ routes: Route[] }>(`/v1/networks/${enc(id)}/routes`),
        api<{ rules: AclRule[] }>(`/v1/networks/${enc(id)}/acl`),
        api<{ pending: KnownPeer[] }>(`/v1/networks/${enc(id)}/pending`),
        api<VnetPool>('/v1/vnet-pool'),
      ])
      setNodes(nd.nodes ?? [])
      setRoutes(rt.routes ?? [])
      setRules(ac.rules ?? [])
      setPending(pd.pending ?? [])
      setPool(vp)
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
        <span className="kicker">签发一次性令牌并复制安装命令；网关离线包目录内执行即可入网</span>
        <Button type="primary" size="small" onClick={() => setEnrollOpen(true)}>
          添加网关
        </Button>
      </div>
      <Table<GwNode>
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
          {
            title: '',
            key: 'ops',
            align: 'right',
            render: (_, r) => (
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
        ]}
      />
      {pending.length > 0 && (
        <div style={{ marginTop: 16 }}>
          <Typography.Title level={5} style={{ marginTop: 0 }}>
            待上线节点（已入网、未注册）
            <span className="kicker" style={{ marginLeft: 8, fontWeight: 400 }}>
              网关离线或尚未启动；租约过期后出现在此
            </span>
          </Typography.Title>
          <Table<KnownPeer>
            rowKey="peer_id"
            size="small"
            pagination={false}
            loading={loading}
            dataSource={pending}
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
              {
                title: '',
                key: 'ops',
                align: 'right',
                render: (_, r) => (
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
            ]}
          />
        </div>
      )}
    </>
  )

  const routesTable = (
    <Table<Route>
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
            {
              key: 'config',
              label: '配置',
              children: (
                <>
                  <SegmentCard network={id} pool={pool} onChanged={() => void load()} />
                  <NetworkConfigForm network={id} />
                </>
              ),
            },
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
  )
}
