import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Popconfirm, Space, Table, Tag, message } from 'antd'
import { api, enc } from '../api'
import { isOwnerRole } from '../auth-utils'
import {
  peeringDirectionColor,
  peeringDirectionLabel,
  peeringErrorMessage,
  peeringStatusColor,
  peeringStatusLabel,
  teamLocalNetwork,
  teamPeerNetwork,
} from '../peering'
import type { PeeringNetworkRef, TeamPeering, TeamRole } from '../types'
import { fmtTime } from '../utils'

interface Props {
  teamId: number
  role: TeamRole | null
}

function NetworkRef({ n, link = true }: { n: PeeringNetworkRef; link?: boolean }) {
  return (
    <Space size={6} wrap>
      {link ? (
        <Link to={`/networks/${enc(n.id)}`}>{n.name || n.id}</Link>
      ) : (
        <span>{n.name || n.id}</span>
      )}
      <span className="kicker mono">{n.id}</span>
      {n.vnet_placement ? (
        <Tag className="mono">{n.vnet_placement}</Tag>
      ) : (
        <Tag color="orange">legacy</Tag>
      )}
    </Space>
  )
}

// peer_team 缺省 = 旧行（团队内互联），按本团队处理。
function isSameTeamPeer(p: TeamPeering, teamId: number): boolean {
  return !p.peer_team || p.peer_team.id === teamId
}

function peerTeamLabel(p: TeamPeering, teamId: number): string {
  const pt = p.peer_team
  if (!pt || pt.id === teamId) return '本团队'
  return pt.name ? `${pt.name} · #${pt.id}` : `团队 #${pt.id}`
}

export default function TeamPeerings({ teamId, role }: Props) {
  const owner = isOwnerRole(role)
  const [peerings, setPeerings] = useState<TeamPeering[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [actionErr, setActionErr] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ peerings: TeamPeering[] }>(`/v1/teams/${teamId}/peerings`)
      setPeerings(res.peerings ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [teamId])

  useEffect(() => {
    void load()
  }, [load])

  const decide = async (p: TeamPeering, accept: boolean) => {
    const peer = teamPeerNetwork(p)
    const peerName = peer.name || peer.id
    setActionErr('')
    try {
      await api(`/v1/teams/${teamId}/peerings/${p.id}/${accept ? 'accept' : 'reject'}`, {
        method: 'POST',
      })
      message.success(
        accept
          ? `已批准与 ${peerName}（${peerTeamLabel(p, teamId)}）的互联`
          : `已拒绝与 ${peerName} 的互联请求`,
      )
      void load()
    } catch (e) {
      setActionErr(peeringErrorMessage(e))
      void load()
    }
  }

  return (
    <>
      <div className="kicker" style={{ marginBottom: 12 }}>
        跨团队请求仅目标团队主管理员可批准/拒绝；发出与团队内记录只读。团队内互联请在对应网络详情的「互联网络」中审批。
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
      <Table<TeamPeering>
        rowKey="id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={peerings}
        locale={{ emptyText: <div className="kicker">暂无互联记录</div> }}
        columns={[
          {
            title: '方向',
            dataIndex: 'direction',
            render: (v: TeamPeering['direction']) => (
              <Tag color={peeringDirectionColor(v)}>{peeringDirectionLabel(v)}</Tag>
            ),
          },
          {
            title: '本团队网络',
            key: 'local_network',
            render: (_, r) => <NetworkRef n={teamLocalNetwork(r)} />,
          },
          {
            title: '对端网络',
            key: 'peer_network',
            render: (_, r) => (
              <NetworkRef n={teamPeerNetwork(r)} link={isSameTeamPeer(r, teamId)} />
            ),
          },
          {
            title: '对端团队',
            key: 'peer_team',
            render: (_, r) => {
              const pt = r.peer_team
              if (!pt || pt.id === teamId) return <Tag>本团队</Tag>
              return (
                <Tag color="purple">
                  {pt.name || '团队'} · #{pt.id}
                </Tag>
              )
            },
          },
          {
            title: '状态',
            dataIndex: 'status',
            render: (v: TeamPeering['status']) => (
              <Tag color={peeringStatusColor(v)}>{peeringStatusLabel(v)}</Tag>
            ),
          },
          {
            title: '发起人',
            dataIndex: 'requested_by',
            render: (v: number) => <span className="kicker">{v ? `用户 #${v}` : '—'}</span>,
          },
          {
            title: '发起时间',
            dataIndex: 'created_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: '',
            key: 'ops',
            align: 'right',
            render: (_, r) => {
              // 仅目标团队（incoming）的待批准请求可操作；发出/团队内记录只读。
              if (r.direction === 'incoming' && r.status === 'pending') {
                if (!owner) return <span className="kicker">等待主管理员处理</span>
                const peer = teamPeerNetwork(r)
                const peerName = peer.name || peer.id
                return (
                  <Space size={0}>
                    <Popconfirm
                      title={`批准与 ${peerName}（${peerTeamLabel(r, teamId)}）的互联？`}
                      okText="批准"
                      cancelText="取消"
                      onConfirm={() => void decide(r, true)}
                    >
                      <Button type="link" size="small">
                        批准
                      </Button>
                    </Popconfirm>
                    <Popconfirm
                      title="拒绝该互联请求？"
                      okText="拒绝"
                      cancelText="取消"
                      onConfirm={() => void decide(r, false)}
                    >
                      <Button type="link" size="small" danger>
                        拒绝
                      </Button>
                    </Popconfirm>
                  </Space>
                )
              }
              if (r.direction === 'outgoing' && r.status === 'pending') {
                return <span className="kicker">等待对端团队主管理员处理</span>
              }
              if (r.direction === 'internal' && r.status === 'pending') {
                return <span className="kicker">请在网络详情中审批</span>
              }
              return <span className="kicker">只读</span>
            },
          },
        ]}
      />
    </>
  )
}
