import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Alert, Breadcrumb, Button, Popconfirm, Space, Table, Tabs, Tag, Typography, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import { canWriteNetwork } from '../auth-utils'
import AccessTag from '../components/AccessTag'
import PageHeader from '../components/PageHeader'
import AddRuleModal from '../components/AddRuleModal'
import EnrollCommandModal from '../components/EnrollCommandModal'
import NetworkConfigForm from '../components/NetworkConfigForm'
import NetworkMembers from '../components/NetworkMembers'
import NodeConfigDrawer from '../components/NodeConfigDrawer'
import type { GwNode, KnownPeer, Network, NetworkAccess, ProxyRule } from '../types'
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
  const { t } = useTranslation()
  const applied = n.applied_config_revision ?? 0
  const current = n.config_revision ?? 0
  let tag
  if (n.restart_pending) tag = <Tag color="orange">{t('common.pendingRestart')}</Tag>
  else if (applied === 0) tag = <Tag>{t('common.notReported')}</Tag>
  else if (applied < current) tag = <Tag color="gold">{t('common.pendingApply')}</Tag>
  else tag = <Tag color="green">{t('common.latest')}</Tag>
  return (
    <>
      <span className="kicker">
        {applied === 0 ? '—' : applied}/{current}
      </span>{' '}
      {tag}
    </>
  )
}

function ownerText(n: Network | null, none: string): string {
  if (!n) return none
  if (n.owner_username) return n.owner_username
  if (n.owner_user_id) return `#${n.owner_user_id}`
  return none
}

export default function NetworkDetail() {
  const { t } = useTranslation()
  const { id = '' } = useParams()
  const [network, setNetwork] = useState<Network | null>(null)
  const writable = canWriteNetwork(network)
  const [tab, setTab] = useState('nodes')
  const [nodes, setNodes] = useState<GwNode[]>([])
  const [rules, setRules] = useState<ProxyRule[]>([])
  const [pending, setPending] = useState<KnownPeer[]>([])
  const [err, setErr] = useState('')
  const [addOpen, setAddOpen] = useState(false)
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [drawerNode, setDrawerNode] = useState<GwNode | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [detail, nd, ac, pd] = await Promise.all([
        api<{ network: Network; access: NetworkAccess }>(`/v1/networks/${enc(id)}`),
        api<{ nodes: GwNode[] }>(`/v1/networks/${enc(id)}/nodes`),
        api<{ rules: ProxyRule[] }>(`/v1/networks/${enc(id)}/proxy-acl`),
        api<{ pending: KnownPeer[] }>(`/v1/networks/${enc(id)}/pending`),
      ])
      setNetwork({ ...detail.network, access: detail.access ?? detail.network.access })
      setNodes(nd.nodes ?? [])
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
      await api(`/v1/networks/${enc(id)}/proxy-acl/${rid}`, { method: 'DELETE' })
      message.success(t('acl.deleted', { id: rid }))
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const revoke = async (peerID: string) => {
    try {
      await api(`/v1/networks/${enc(id)}/nodes/${enc(peerID)}/revoke`, { method: 'POST' })
      message.success(t('networkDetail.nodes.revoked'))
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
          {t('networkDetail.nodes.hint')}
          {!writable && t('networkDetail.nodes.readOnlySuffix')}
        </span>
        {writable && (
          <Button type="primary" size="small" onClick={() => setEnrollOpen(true)}>
            {t('networkDetail.nodes.add')}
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
          emptyText: <div className="kicker">{t('networkDetail.nodes.empty')}</div>,
        }}
        columns={[
          {
            title: t('networkDetail.nodes.peerId'),
            dataIndex: 'peer_id',
            render: (v: string) => (
              <Typography.Text
                className="mono"
                copyable={{ text: v, tooltips: [t('common.copy'), t('common.copied')] }}
              >
                {shortId(v, 18)}
              </Typography.Text>
            ),
          },
          {
            title: t('networkDetail.nodes.egress'),
            dataIndex: 'egress_cidrs',
            render: (v: string[] | null) => <TagList arr={v} />,
          },
          {
            title: t('networkDetail.nodes.proxy'),
            dataIndex: 'proxy_enabled',
            render: (v: boolean) =>
              v ? <Tag color="green">SOCKS5</Tag> : <Tag>{t('networkDetail.nodes.proxyOff')}</Tag>,
          },
          {
            title: t('networkDetail.nodes.addrs'),
            dataIndex: 'addrs',
            render: (v: string[] | null) => <TagList arr={v} />,
          },
          {
            title: t('networkDetail.nodes.relay'),
            dataIndex: 'relay_addrs',
            render: (v: string[] | null) =>
              v && v.length ? <Tag>{t('networkDetail.nodes.relayReserved')}</Tag> : <span className="kicker">{t('common.none')}</span>,
          },
          {
            title: t('networkDetail.nodes.configRevision'),
            key: 'cfg',
            render: (_, r) => <ConfigRevisionCell n={r} />,
          },
          {
            title: t('networkDetail.nodes.versionHeartbeat'),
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
                        {t('common.config')}
                      </Button>
                      <Popconfirm
                        title={t('networkDetail.nodes.revokeConfirm', { peer: shortId(r.peer_id, 12) })}
                        okText={t('common.revoke')}
                        cancelText={t('common.cancel')}
                        onConfirm={() => void revoke(r.peer_id)}
                      >
                        <Button type="link" size="small" danger>
                          {t('common.revoke')}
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

  const aclTable = (
    <>
      <Table<ProxyRule>
        scroll={{ x: 760 }}
        rowKey="id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={rules}
        locale={{
          emptyText: (
            <div className="kicker">
              {t('acl.emptyPrefix')}
              <b>{t('acl.emptyStrong')}</b>
              {t('acl.emptySuffix')}
            </div>
          ),
        }}
        columns={[
          { title: t('acl.columns.id'), dataIndex: 'id', render: (v: number) => <span className="mono">{v}</span> },
          {
            title: t('acl.columns.destCidr'),
            dataIndex: 'dest_cidr',
            render: (v: string) => <Tag className="mono">{v}</Tag>,
          },
          { title: t('acl.columns.protocol'), dataIndex: 'protocol' },
          {
            title: t('acl.columns.ports'),
            dataIndex: 'ports',
            render: (v: string) => (v ? <span className="mono">{v}</span> : <span className="kicker">{t('common.any')}</span>),
          },
          {
            title: t('acl.columns.status'),
            dataIndex: 'enabled',
            render: (v: boolean) =>
              v ? <Tag color="green">{t('acl.enabled')}</Tag> : <Tag>{t('acl.disabled')}</Tag>,
          },
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, r: ProxyRule) => (
                    <Popconfirm
                      title={t('acl.deleteConfirm', { id: r.id })}
                      okText={t('common.delete')}
                      cancelText={t('common.cancel')}
                      onConfirm={() => void delRule(r.id)}
                    >
                      <Button type="link" size="small" danger>
                        {t('common.delete')}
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
          <Button type="primary" onClick={() => setAddOpen(true)}>
            {t('acl.add')}
          </Button>
          <span className="kicker">{t('acl.hint')}</span>
        </div>
      )}
    </>
  )

  const pendingTable = (
    <>
      <div className="kicker" style={{ marginBottom: 8 }}>
        {t('networkDetail.pending.hint')}
      </div>
      <Table<KnownPeer>
        scroll={{ x: 760 }}
        rowKey="peer_id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={pending}
        locale={{ emptyText: <div className="kicker">{t('networkDetail.pending.empty')}</div> }}
        columns={[
          {
            title: t('networkDetail.pending.peerId'),
            dataIndex: 'peer_id',
            render: (v: string) => (
              <Typography.Text
                className="mono"
                copyable={{ text: v, tooltips: [t('common.copy'), t('common.copied')] }}
              >
                {shortId(v, 18)}
              </Typography.Text>
            ),
          },
          {
            title: t('networkDetail.pending.firstEnrolled'),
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
                      title={t('networkDetail.pending.revokeConfirm', { peer: shortId(r.peer_id, 12) })}
                      okText={t('common.revoke')}
                      cancelText={t('common.cancel')}
                      onConfirm={() => void revoke(r.peer_id)}
                    >
                      <Button type="link" size="small" danger>
                        {t('common.revoke')}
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
        items={[{ title: <Link to="/networks">{t('networkDetail.breadcrumb')}</Link> }, { title: id }]}
      />
      <PageHeader
        eyebrow={t('eyebrow.networkDetail')}
        title={network?.name || id}
        description={
          <>
            ID <span className="mono">{id}</span> ·{' '}
            {t('networkDetail.owner', { owner: ownerText(network, t('common.none')) })}
          </>
        }
        actions={
          <Space wrap>
            <AccessTag access={network?.access} />
            {!writable && network && (
              <span className="access-tag access-tag--member">{t('networkDetail.readOnly')}</span>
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
            { key: 'nodes', label: t('networkDetail.tabs.nodes'), children: nodesTable },
            { key: 'acl', label: t('networkDetail.tabs.acl'), children: aclTable },
            { key: 'pending', label: t('networkDetail.tabs.pending'), children: pendingTable },
            {
              key: 'config',
              label: t('networkDetail.tabs.config'),
              children: <NetworkConfigForm network={id} readOnly={!writable} />,
            },
            {
              key: 'members',
              label: t('networkDetail.tabs.members'),
              children: (
                <>
                  <div className="kicker" style={{ marginBottom: 8 }}>
                    {t('networkDetail.membersHint')}
                  </div>
                  <NetworkMembers
                    network={id}
                    writable={writable}
                    ownerUsername={network?.owner_username}
                  />
                </>
              ),
            },
          ]}
        />
        </div>
      </section>

      {writable && (
        <>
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
