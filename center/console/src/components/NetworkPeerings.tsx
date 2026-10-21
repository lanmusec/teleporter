import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Alert,
  AutoComplete,
  Button,
  Input,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tag,
  message,
} from 'antd'
import { api, enc } from '../api'
import { useAuth } from '../auth'
import { canAdmin, isOwnerRole } from '../auth-utils'
import { peeringErrorMessage, peeringStatusColor, peeringStatusLabel } from '../peering'
import type { CreatePeeringPayload, Network, Peering, VnetPlacementOverview } from '../types'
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

  const [createTarget, setCreateTarget] = useState('')
  const [createTeamId, setCreateTeamId] = useState('')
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

  const peerNetworkOf = (p: Peering) => p.peer_network ?? p.peer
  const isSameTeamPeer = (p: Peering) => !p.peer_team || p.peer_team.id === teamId

  // 网络 id（slug）仅在团队内唯一：跨团队对端网络可能与本地候选同名，
  // 只有同团队 peering 才占用本地网络候选（peer_team 缺省视为同团队）。
  const busyPeers = new Set(
    peerings
      .filter((p) => (p.status === 'pending' || p.status === 'active') && isSameTeamPeer(p))
      .map((p) => peerNetworkOf(p).id),
  )
  const candidates = networks.filter(
    (n) =>
      n.id !== network &&
      (n.vnet_placement ?? '').trim() !== '' &&
      !busyPeers.has(n.id),
  )

  // 目标团队 ID 留空 = 本团队；填写其他团队即为跨团队（仅 owner 可发起）。
  const targetTeamRaw = createTeamId.trim()
  const targetTeamNum = targetTeamRaw === '' ? undefined : Number(targetTeamRaw)
  const targetTeamInvalid =
    targetTeamNum !== undefined && (!Number.isSafeInteger(targetTeamNum) || targetTeamNum <= 0)
  const crossTeam =
    targetTeamNum !== undefined && Number.isFinite(targetTeamNum) && targetTeamNum !== teamId

  const create = async () => {
    const target = createTarget.trim()
    if (!target) {
      setActionErr('请输入目标网络 ID')
      return
    }
    if (targetTeamInvalid) {
      setActionErr('目标团队 ID 须为正整数；留空表示本团队')
      return
    }
    if (crossTeam && !owner) {
      setActionErr('跨团队互联仅主管理员（owner）可发起，请由目标团队提供团队 ID 与网络 ID')
      return
    }
    const payload: CreatePeeringPayload = {
      target_network: target,
      ...(targetTeamNum !== undefined && Number.isFinite(targetTeamNum)
        ? { target_team_id: targetTeamNum }
        : {}),
    }
    setCreateBusy(true)
    setActionErr('')
    try {
      await api(`/v1/networks/${enc(network)}/peerings`, {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      message.success(
        crossTeam
          ? '跨团队互联请求已创建，待目标团队主管理员批准'
          : '互联请求已创建，待主管理员批准',
      )
      setCreateTarget('')
      setCreateTeamId('')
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
      message.success(
        accept ? `已批准与 ${peerNetworkOf(p).name || peerNetworkOf(p).id} 的互联` : '已拒绝互联请求',
      )
      void load()
    } catch (e) {
      setActionErr(peeringErrorMessage(e))
    }
  }

  const revoke = async (p: Peering) => {
    setActionErr('')
    try {
      await api(`/v1/networks/${enc(network)}/peerings/${p.id}`, { method: 'DELETE' })
      message.success(`已撤销与 ${peerNetworkOf(p).name || peerNetworkOf(p).id} 的互联`)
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
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'flex-end',
                  gap: 4,
                }}
              >
                <Space wrap>
                  <Input
                    size="small"
                    style={{ width: 180 }}
                    placeholder="目标团队 ID（可选）"
                    value={createTeamId}
                    onChange={(e) => setCreateTeamId(e.target.value)}
                    allowClear
                  />
                  <AutoComplete
                    size="small"
                    style={{ width: 280 }}
                    placeholder={
                      crossTeam ? '输入对方网络 ID（由对方提供）' : '选择或输入对端网络 ID'
                    }
                    value={createTarget}
                    onChange={(v) => setCreateTarget(typeof v === 'string' ? v : '')}
                    options={
                      crossTeam
                        ? []
                        : candidates.map((n) => ({
                            value: n.id,
                            label: `${n.name || n.id}（${n.id} · ${n.vnet_placement}）`,
                          }))
                    }
                  />
                  <Button
                    type="primary"
                    size="small"
                    loading={createBusy}
                    disabled={
                      createBusy || !createTarget.trim() || targetTeamInvalid || (crossTeam && !owner)
                    }
                    onClick={() => void create()}
                  >
                    发起互联
                  </Button>
                </Space>
                <span className="kicker">
                  目标团队 ID 留空 = 本团队；跨团队需 owner，团队 ID 与网络 ID 由对方提供。
                </span>
                {crossTeam && (
                  <span className="kicker" style={{ color: owner ? undefined : '#cf1322' }}>
                    {owner
                      ? `跨团队请求将以待批准状态发送，需目标团队 #${targetTeamNum} 的主管理员批准。`
                      : `跨团队互联仅主管理员（owner）可发起；当前角色不能向团队 #${targetTeamNum} 发起。`}
                  </span>
                )}
              </div>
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
              暂无互联记录；发起后需主管理员批准（双方网络均须已设置虚拟段放置，跨团队由目标团队主管理员批准）
            </div>
          ),
        }}
        columns={[
          {
            title: '对端网络',
            key: 'peer_network',
            render: (_, r) => {
              const pn = peerNetworkOf(r)
              return (
                <Space size={6} wrap>
                  {isSameTeamPeer(r) ? (
                    <Link to={`/networks/${enc(pn.id)}`}>{pn.name || pn.id}</Link>
                  ) : (
                    <span>{pn.name || pn.id}</span>
                  )}
                  <span className="kicker mono">{pn.id}</span>
                </Space>
              )
            },
          },
          {
            title: '对端团队',
            key: 'peer_team',
            render: (_, r) => {
              if (!r.peer_team) return <span className="kicker">—</span>
              if (isSameTeamPeer(r)) return <Tag>本团队</Tag>
              return (
                <Tag color="purple">
                  {r.peer_team.name || '团队'} · #{r.peer_team.id}
                </Tag>
              )
            },
          },
          {
            title: '对端虚拟段',
            key: 'peer_placement',
            render: (_, r) => {
              const placement = peerNetworkOf(r).vnet_placement
              return placement ? (
                <Tag className="mono">{placement}</Tag>
              ) : (
                <span className="kicker">—</span>
              )
            },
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
              // 批准/拒绝仅本团队主管理员且限同团队；跨团队由目标团队 owner 在团队设置处理。
              // 撤销（含 pending/active）任一侧 owner 均可。
              if (!owner) return null
              if (r.status !== 'pending' && r.status !== 'active') return null
              const peerName = peerNetworkOf(r).name || peerNetworkOf(r).id
              const sameTeam = isSameTeamPeer(r)
              return (
                <Space size={0}>
                  {r.status === 'pending' && sameTeam && teamId !== undefined && (
                    <>
                      <Popconfirm
                        title={`批准与 ${peerName} 的互联？`}
                        okText="批准"
                        cancelText="取消"
                        onConfirm={() => void decide(r, true)}
                      >
                        <Button type="link" size="small">
                          批准
                        </Button>
                      </Popconfirm>
                      <Popconfirm
                        title={`拒绝与 ${peerName} 的互联请求？`}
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
                  {r.status === 'pending' && !sameTeam && (
                    <span className="kicker">跨团队请求待目标团队 owner 在团队设置中处理</span>
                  )}
                  <Popconfirm
                    title={
                      r.status === 'active'
                        ? `撤销与 ${peerName} 的互联？流量将立即中断`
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
