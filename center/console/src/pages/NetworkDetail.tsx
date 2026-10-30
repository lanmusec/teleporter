import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Alert, Breadcrumb, Button, Input, Modal, Popconfirm, Space, Table, Tabs, Tag, Typography, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import { canWriteNetwork } from '../auth-utils'
import AccessTag from '../components/AccessTag'
import PageHeader from '../components/PageHeader'
import AddGatewayModal from '../components/AddGatewayModal'
import NetworkMembers from '../components/NetworkMembers'
import NetworkOverlay from '../components/NetworkOverlay'
import NetworkAccessGrants from '../components/NetworkAccessGrants'
import type { GatewayInvite, GwNode, KnownPeer, Network, NetworkAccess } from '../types'
import { fmtTime, relTime, shortId } from '../utils'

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
  const [pending, setPending] = useState<KnownPeer[]>([])
  const [invites, setInvites] = useState<GatewayInvite[]>([])
  const [err, setErr] = useState('')
  const [addGatewayOpen, setAddGatewayOpen] = useState(false)
  const [loading, setLoading] = useState(true)
  const [renameOpen, setRenameOpen] = useState(false)
  const [renamePeer, setRenamePeer] = useState('')
  const [renameValue, setRenameValue] = useState('')
  const [renameBusy, setRenameBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [detail, nd, pd, iv] = await Promise.all([
        api<{ network: Network; access: NetworkAccess }>(`/v1/networks/${enc(id)}`),
        api<{ nodes: GwNode[] }>(`/v1/networks/${enc(id)}/nodes`),
        api<{ pending: KnownPeer[] }>(`/v1/networks/${enc(id)}/pending`),
        api<{ invites: GatewayInvite[] }>(`/v1/networks/${enc(id)}/gateway-invites`),
      ])
      setNetwork({ ...detail.network, access: detail.access ?? detail.network.access })
      setNodes(nd.nodes ?? [])
      setPending(pd.pending ?? [])
      setInvites(iv.invites ?? [])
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

  const revoke = async (peerID: string) => {
    try {
      await api(`/v1/networks/${enc(id)}/nodes/${enc(peerID)}/revoke`, { method: 'POST' })
      message.success(t('networkDetail.nodes.revoked'))
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const openRename = (peerID: string, current?: string) => {
    setRenamePeer(peerID)
    setRenameValue(current ?? '')
    setRenameOpen(true)
  }

  const saveRename = async () => {
    if (!renamePeer) return
    setRenameBusy(true)
    try {
      await api(`/v1/networks/${enc(id)}/gateways/${enc(renamePeer)}/name`, {
        method: 'PUT',
        body: JSON.stringify({ display_name: renameValue }),
      })
      message.success(t('networkDetail.renameSaved'))
      setRenameOpen(false)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setRenameBusy(false)
    }
  }

  const revokeInvite = async (inviteID: string) => {
    try {
      await api(`/v1/networks/${enc(id)}/gateway-invites/${enc(inviteID)}`, { method: 'DELETE' })
      message.success(t('networkDetail.invites.revoked'))
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const invitesBlock = invites.length > 0 && (
    <div style={{ marginBottom: 20 }}>
      <div style={{ marginBottom: 8 }}>
        <div className="eyebrow">{t('networkDetail.invites.title')}</div>
        <div className="kicker">{t('networkDetail.invites.hint')}</div>
      </div>
      <Table<GatewayInvite>
        scroll={{ x: 640 }}
        rowKey="id"
        size="small"
        pagination={false}
        dataSource={invites}
        columns={[
          {
            title: t('networkDetail.invites.id'),
            dataIndex: 'id',
            render: (v: string) => (
              <Typography.Text
                className="mono"
                copyable={{ text: v, tooltips: [t('common.copy'), t('common.copied')] }}
              >
                {shortId(v, 16)}
              </Typography.Text>
            ),
          },
          {
            title: t('networkDetail.invites.name'),
            dataIndex: 'display_name',
            render: (v?: string) => v || <span className="kicker">—</span>,
          },
          {
            title: t('networkDetail.invites.creator'),
            key: 'creator',
            render: (_, r) =>
              r.created_by_username || (r.created_by ? `#${r.created_by}` : t('common.none')),
          },
          {
            title: t('networkDetail.invites.createdAt'),
            dataIndex: 'created_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: t('networkDetail.invites.expiresAt'),
            dataIndex: 'expires_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, r: GatewayInvite) => (
                    <Popconfirm
                      title={t('networkDetail.invites.revokeConfirm', { id: shortId(r.id, 12) })}
                      okText={t('common.revoke')}
                      cancelText={t('common.cancel')}
                      onConfirm={() => void revokeInvite(r.id)}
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
    </div>
  )

  const nodesTable = (
    <>
      {invitesBlock}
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
          <Button type="primary" size="small" onClick={() => setAddGatewayOpen(true)}>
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
            title: t('networkDetail.nodes.name'),
            dataIndex: 'display_name',
            width: 150,
            render: (v: string | undefined, r: GwNode) =>
              v ? <span>{v}</span> : <span className="kicker mono">{shortId(r.peer_id, 12)}</span>,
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
                    <Space size={0}>
                      <Button type="link" size="small" onClick={() => openRename(r.peer_id, r.display_name)}>
                        {t('networkDetail.rename')}
                      </Button>
                      <Popconfirm
                        title={t('networkDetail.nodes.revokeConfirm', { peer: shortId(r.peer_id, 12) })}
                        okText={t('common.revoke')}
                        cancelText={t('common.cancel')}
                        styles={{ root: { maxWidth: 320 } }}
                        onConfirm={() => void revoke(r.peer_id)}
                      >
                        <Button type="link" size="small" danger>
                          {t('common.revoke')}
                        </Button>
                      </Popconfirm>
                    </Space>
                  ),
                },
              ]
            : []),
        ]}
      />
    </>
  )

  const accessGrantsTable = <NetworkAccessGrants network={network} writable={writable} />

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
            title: t('networkDetail.pending.name'),
            dataIndex: 'display_name',
            width: 150,
            render: (v: string | undefined, r: KnownPeer) =>
              v ? <span>{v}</span> : <span className="kicker mono">{shortId(r.peer_id, 12)}</span>,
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
                    <Space size={0}>
                      <Button type="link" size="small" onClick={() => openRename(r.peer_id, r.display_name)}>
                        {t('networkDetail.rename')}
                      </Button>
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
                    </Space>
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
            ...(writable
              ? [
                  {
                    key: 'overlay',
                    label: t('networkDetail.tabs.overlay'),
                    children: <NetworkOverlay network={id} />,
                  },
                ]
              : []),
            { key: 'accessGrants', label: t('networkDetail.tabs.accessGrants'), children: accessGrantsTable },
            { key: 'pending', label: t('networkDetail.tabs.pending'), children: pendingTable },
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
        <AddGatewayModal
          open={addGatewayOpen}
          network={id}
          onClose={() => setAddGatewayOpen(false)}
          onCreated={() => void load()}
        />
      )}

      <Modal
        title={t('networkDetail.renameTitle', { peer: shortId(renamePeer, 12) })}
        open={renameOpen}
        onCancel={() => setRenameOpen(false)}
        onOk={() => void saveRename()}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
        confirmLoading={renameBusy}
        destroyOnHidden
      >
        <div className="kicker" style={{ marginBottom: 6 }}>
          {t('networkDetail.renameHint')}
        </div>
        <Input
          value={renameValue}
          onChange={(e) => setRenameValue(e.target.value)}
          maxLength={64}
          placeholder={t('networkDetail.renamePlaceholder')}
          onPressEnter={() => void saveRename()}
        />
      </Modal>
    </div>
  )
}
