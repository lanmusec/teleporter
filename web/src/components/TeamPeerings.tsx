import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Popconfirm, Space, Table, Tag, message } from 'antd'
import { api, enc } from '../api'
import { isOwnerRole } from '../auth-utils'
import { peeringErrorMessage } from '../peering'
import type { PeeringNetworkRef, TeamPeering, TeamRole } from '../types'
import { fmtTime } from '../utils'

interface Props {
  teamId: number
  role: TeamRole | null
}

function NetworkRef({ n }: { n: PeeringNetworkRef }) {
  return (
    <Space size={6} wrap>
      <Link to={`/networks/${enc(n.id)}`}>{n.name || n.id}</Link>
      <span className="kicker mono">{n.id}</span>
      {n.vnet_placement ? (
        <Tag className="mono">{n.vnet_placement}</Tag>
      ) : (
        <Tag color="orange">legacy</Tag>
      )}
    </Space>
  )
}

export default function TeamPeerings({ teamId, role }: Props) {
  const owner = isOwnerRole(role)
  const [peerings, setPeerings] = useState<TeamPeering[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ peerings: TeamPeering[] }>(
        `/v1/teams/${teamId}/peerings?status=pending`,
      )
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
    try {
      await api(`/v1/teams/${teamId}/peerings/${p.id}/${accept ? 'accept' : 'reject'}`, {
        method: 'POST',
      })
      message.success(
        accept
          ? `已批准 ${p.network_a.name || p.network_a.id} ↔ ${p.network_b.name || p.network_b.id} 互联`
          : '已拒绝互联请求',
      )
      void load()
    } catch (e) {
      message.error(peeringErrorMessage(e))
      void load()
    }
  }

  return (
    <>
      <div className="kicker" style={{ marginBottom: 12 }}>
        同团队网络互联请求；发送方与接收方网络均须已设置虚拟段放置。仅主管理员可批准/拒绝。
      </div>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Table<TeamPeering>
        rowKey="id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={peerings}
        locale={{ emptyText: <div className="kicker">暂无待处理的互联请求</div> }}
        columns={[
          {
            title: '网络 A',
            key: 'network_a',
            render: (_, r) => <NetworkRef n={r.network_a} />,
          },
          {
            title: '网络 B',
            key: 'network_b',
            render: (_, r) => <NetworkRef n={r.network_b} />,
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
            render: (_, r) =>
              owner ? (
                <Space size={0}>
                  <Popconfirm
                    title={`批准 ${r.network_a.name || r.network_a.id} ↔ ${r.network_b.name || r.network_b.id} 互联？`}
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
              ) : (
                <span className="kicker">等待主管理员处理</span>
              ),
          },
        ]}
      />
    </>
  )
}
