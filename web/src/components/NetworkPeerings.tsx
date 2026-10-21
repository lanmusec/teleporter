import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Alert,
  AutoComplete,
  Button,
  Modal,
  Popconfirm,
  Select,
  Space,
  Table,
  Tag,
  message,
} from 'antd'
import { api, enc } from '../api'
import { useAuth } from '../auth'
import { canAdmin, isOwnerRole } from '../auth-utils'
import { peeringErrorMessage, peeringStatusColor, peeringStatusLabel } from '../peering'
import type { Network, Peering, VnetPlacementOverview } from '../types'
import { fmtTime } from '../utils'

interface Props {
  network: string
}

export default function NetworkPeerings({ network }: Props) {
  const { role, activeTeam } = useAuth()
  const admin = canAdmin(role)
  const owner = isOwnerRole(role)
  const teamId = activeTeam?.id

  const [peerings, setPeerings] = useState<Peering[]>([])
  const [networks, setNetworks] = useState<Network[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [actionErr, setActionErr] = useState('')

  const [createTarget, setCreateTarget] = useState<string>()
  const [createBusy, setCreateBusy] = useState(false)

  const [placements, setPlacements] = useState<VnetPlacementOverview | null>(null)
  const [placementErr, setPlacementErr] = useState('')
  const [placementOpen, setPlacementOpen] = useState(false)
  const [placementValue, setPlacementValue] = useState('')
  const [placementBusy, setPlacementBusy] = useState(false)
  const [placementActionErr, setPlacementActionErr] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [ns, ps] = await Promise.all([
        api<{ networks: Network[] }>('/v1/networks'),
        api<{ peerings: Peering[] }>(`/v1/networks/${enc(network)}/peerings`),
      ])
      setNetworks(ns.networks ?? [])
      setPeerings(ps.peerings ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [network])

  // 空闲段接口仅 owner/admin 可读；失败不影响查看已有互联。
  const loadPlacements = useCallback(async () => {
    if (!admin) return
    try {
      const res = await api<VnetPlacementOverview>('/v1/vnet-placements')
      setPlacements(res)
      setPlacementErr('')
    } catch (e) {
      setPlacementErr((e as Error).message)
    }
  }, [admin])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    void loadPlacements()
  }, [loadPlacements])

  const own = networks.find((n) => n.id === network)
  const ownPlacement = (own?.vnet_placement ?? '').trim()
  const busyPeers = new Set(
    peerings
      .filter((p) => p.status === 'pending' || p.status === 'active')
      .map((p) => p.peer.id),
  )
  const candidates = networks.filter(
    (n) =>
      n.id !== network &&
      (n.vnet_placement ?? '').trim() !== '' &&
      !busyPeers.has(n.id),
  )

  const create = async () => {
    if (!createTarget) return
    setCreateBusy(true)
    setActionErr('')
    try {
      await api(`/v1/networks/${enc(network)}/peerings`, {
        method: 'POST',
        body: JSON.stringify({ target_network: createTarget }),
      })
      message.success('互联请求已创建，待主管理员批准')
      setCreateTarget(undefined)
      void load()
    } catch (e) {
      setActionErr(peeringErrorMessage(e))
    } finally {
      setCreateBusy(false)
    }
  }

  const decide = async (p: Peering, accept: boolean) => {
    if (!teamId) return
    setActionErr('')
    try {
      await api(`/v1/teams/${teamId}/peerings/${p.id}/${accept ? 'accept' : 'reject'}`, {
        method: 'POST',
      })
      message.success(accept ? `已批准与 ${p.peer.name || p.peer.id} 的互联` : '已拒绝互联请求')
      void load()
    } catch (e) {
      setActionErr(peeringErrorMessage(e))
    }
  }

  const revoke = async (p: Peering) => {
    setActionErr('')
    try {
      await api(`/v1/networks/${enc(network)}/peerings/${p.id}`, { method: 'DELETE' })
      message.success(`已撤销与 ${p.peer.name || p.peer.id} 的互联`)
      void load()
    } catch (e) {
      setActionErr(peeringErrorMessage(e))
    }
  }

  const openPlacement = () => {
    setPlacementValue(ownPlacement || placements?.suggested || '')
    setPlacementActionErr('')
    setPlacementOpen(true)
    if (!placements) void loadPlacements()
  }

  const savePlacement = async () => {
    const cidr = placementValue.trim()
    if (!cidr) {
      setPlacementActionErr('请输入虚拟段 CIDR')
      return
    }
    setPlacementBusy(true)
    setPlacementActionErr('')
    try {
      await api(`/v1/networks/${enc(network)}/vnet-placement`, {
        method: 'PUT',
        body: JSON.stringify({ cidr }),
      })
      message.success('虚拟段放置已保存')
      setPlacementOpen(false)
      await load()
      void loadPlacements()
    } catch (e) {
      setPlacementActionErr(peeringErrorMessage(e))
    } finally {
      setPlacementBusy(false)
    }
  }

  return (
    <div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 8,
          flexWrap: 'wrap',
          marginBottom: 12,
        }}
      >
        <span className="kicker">本网络虚拟段放置：</span>
        {own ? (
          ownPlacement ? (
            <Tag className="mono">{ownPlacement}</Tag>
          ) : (
            <Tag color="orange">未设置（legacy，不可互联）</Tag>
          )
        ) : (
          <span className="kicker">{loading ? '加载中…' : '—'}</span>
        )}
        {admin && (
          <Button size="small" onClick={openPlacement}>
            {ownPlacement ? '修改虚拟段' : '设置虚拟段'}
          </Button>
        )}
        <span style={{ flex: 1 }} />
        {admin &&
          (own ? (
            ownPlacement ? (
              candidates.length > 0 ? (
                <Space>
                  <Select
                    size="small"
                    style={{ width: 280 }}
                    placeholder="选择同团队对端网络"
                    value={createTarget}
                    onChange={setCreateTarget}
                    options={candidates.map((n) => ({
                      value: n.id,
                      label: `${n.name || n.id}（${n.id} · ${n.vnet_placement}）`,
                    }))}
                  />
                  <Button
                    type="primary"
                    size="small"
                    loading={createBusy}
                    disabled={!createTarget}
                    onClick={() => void create()}
                  >
                    发起互联
                  </Button>
                </Space>
              ) : (
                <span className="kicker">
                  无可选对端（需同团队、已设置虚拟段放置且尚未互联的网络）
                </span>
              )
            ) : (
              <span className="kicker">请先设置虚拟段放置后再发起互联</span>
            )
          ) : (
            <span className="kicker">{loading ? '' : '无法确定本网络虚拟段放置'}</span>
          ))}
      </div>

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      {actionErr && (
        <Alert
          type="error"
          showIcon
          closable
          message={actionErr}
          onClose={() => setActionErr('')}
          style={{ marginBottom: 12 }}
        />
      )}

      <Table<Peering>
        rowKey="id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={peerings}
        locale={{
          emptyText: (
            <div className="kicker">
              暂无互联记录；发起后需主管理员批准（双方网络均须已设置虚拟段放置）
            </div>
          ),
        }}
        columns={[
          {
            title: '对端网络',
            key: 'peer',
            render: (_, r) => (
              <Space size={6} wrap>
                <Link to={`/networks/${enc(r.peer.id)}`}>{r.peer.name || r.peer.id}</Link>
                <span className="kicker mono">{r.peer.id}</span>
              </Space>
            ),
          },
          {
            title: '对端虚拟段',
            key: 'peer_placement',
            render: (_, r) =>
              r.peer.vnet_placement ? (
                <Tag className="mono">{r.peer.vnet_placement}</Tag>
              ) : (
                <span className="kicker">—</span>
              ),
          },
          {
            title: '状态',
            dataIndex: 'status',
            render: (v: Peering['status']) => (
              <Tag color={peeringStatusColor(v)}>{peeringStatusLabel(v)}</Tag>
            ),
          },
          {
            title: '发起 / 批准',
            key: 'who',
            render: (_, r) => (
              <span className="kicker">
                {r.requested_by ? `#${r.requested_by}` : '—'} / {r.approved_by ? `#${r.approved_by}` : '—'}
              </span>
            ),
          },
          {
            title: '创建时间',
            dataIndex: 'created_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: '更新时间',
            dataIndex: 'updated_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: '',
            key: 'ops',
            align: 'right',
            render: (_, r) => {
              // 批准/拒绝仅团队主管理员；撤销（含 pending/active）同样仅 owner。
              if (!owner) return null
              if (r.status !== 'pending' && r.status !== 'active') return null
              return (
                <Space size={0}>
                  {r.status === 'pending' && teamId !== undefined && (
                    <>
                      <Popconfirm
                        title={`批准与 ${r.peer.name || r.peer.id} 的互联？`}
                        okText="批准"
                        cancelText="取消"
                        onConfirm={() => void decide(r, true)}
                      >
                        <Button type="link" size="small">
                          批准
                        </Button>
                      </Popconfirm>
                      <Popconfirm
                        title={`拒绝与 ${r.peer.name || r.peer.id} 的互联请求？`}
                        okText="拒绝"
                        cancelText="取消"
                        onConfirm={() => void decide(r, false)}
                      >
                        <Button type="link" size="small" danger>
                          拒绝
                        </Button>
                      </Popconfirm>
                    </>
                  )}
                  <Popconfirm
                    title={
                      r.status === 'active'
                        ? `撤销与 ${r.peer.name || r.peer.id} 的互联？流量将立即中断`
                        : '撤销该互联请求？'
                    }
                    okText="撤销"
                    cancelText="取消"
                    onConfirm={() => void revoke(r)}
                  >
                    <Button type="link" size="small" danger>
                      撤销
                    </Button>
                  </Popconfirm>
                </Space>
              )
            },
          },
        ]}
      />

      <Modal
        title="设置虚拟段放置"
        open={placementOpen}
        onOk={() => void savePlacement()}
        confirmLoading={placementBusy}
        onCancel={() => setPlacementOpen(false)}
        okText="保存"
        cancelText="取消"
        destroyOnHidden
      >
        <p className="kicker" style={{ marginTop: 0 }}>
          仅无节点/路由/enroll token 的空网络可设置；放置块在虚拟地址空间内全局唯一，不能与其他网络重叠。
        </p>
        {placementErr && (
          <Alert
            type="warning"
            showIcon
            message={`无法加载空闲段：${placementErr}`}
            style={{ marginBottom: 12 }}
          />
        )}
        {placements && (
          <p className="kicker">
            地址空间 <span className="mono">{placements.space}</span>；建议{' '}
            <span className="mono">{placements.suggested || '—'}</span>。
          </p>
        )}
        {placementActionErr && (
          <Alert type="error" showIcon message={placementActionErr} style={{ marginBottom: 12 }} />
        )}
        <AutoComplete
          value={placementValue}
          onChange={setPlacementValue}
          style={{ width: '100%' }}
          placeholder="如 10.0.0.0/20；留空请直接选择建议段"
          options={(placements?.free ?? []).map((c) => ({
            value: c,
            label: c === placements?.suggested ? `${c}（建议）` : c,
          }))}
        />
      </Modal>
    </div>
  )
}
