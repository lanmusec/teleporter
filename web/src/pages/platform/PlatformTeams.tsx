import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Drawer,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { usePlatform } from '../../platform'
import { buildPlatformQuery, platformErrorMessage } from '../../platform-api'
import { roleLabel } from '../../auth-utils'
import type {
  PlatformTeam,
  PlatformTeamDetail,
  PlatformTeamMember,
  PlatformNetwork,
  TeamRole,
} from '../../types'
import { fmtTime } from '../../utils'

type SuspendedFilter = '' | 'true' | 'false'

interface ToggleTarget {
  team: PlatformTeam
  suspend: boolean
}

export default function PlatformTeamsPage() {
  const { platformApi } = usePlatform()
  const [teams, setTeams] = useState<PlatformTeam[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const [suspended, setSuspended] = useState<SuspendedFilter>('')
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const [toggle, setToggle] = useState<ToggleTarget | null>(null)
  const [reason, setReason] = useState('')
  const [toggleErr, setToggleErr] = useState('')
  const [toggleBusy, setToggleBusy] = useState(false)

  const [detailId, setDetailId] = useState<number | null>(null)
  const [detail, setDetail] = useState<PlatformTeamDetail | null>(null)
  const [detailErr, setDetailErr] = useState('')
  const [detailLoading, setDetailLoading] = useState(false)
  const [transferTarget, setTransferTarget] = useState<number | undefined>(undefined)
  const [actionBusy, setActionBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const qs = buildPlatformQuery({
        query: query || undefined,
        suspended: suspended === '' ? undefined : suspended,
        limit: pageSize,
        offset: (page - 1) * pageSize,
      })
      const res = await platformApi<{ teams: PlatformTeam[]; total: number }>(
        `/v1/platform/teams${qs}`,
      )
      setTeams(res.teams ?? [])
      setTotal(res.total ?? 0)
      setErr('')
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [platformApi, query, suspended, page, pageSize])

  useEffect(() => {
    void load()
  }, [load])

  const openDetail = useCallback(
    async (id: number) => {
      setDetailId(id)
      setDetail(null)
      setDetailErr('')
      setDetailLoading(true)
      try {
        setDetail(await platformApi<PlatformTeamDetail>(`/v1/platform/teams/${id}`))
      } catch (e) {
        setDetailErr(platformErrorMessage(e))
      } finally {
        setDetailLoading(false)
      }
    },
    [platformApi],
  )

  const transferOwner = async () => {
    if (!detailId || !transferTarget) return
    setActionBusy(true)
    try {
      await platformApi(`/v1/platform/teams/${detailId}/transfer-owner`, {
        method: 'POST',
        body: JSON.stringify({ user_id: transferTarget }),
      })
      message.success('主管理员已移交')
      setTransferTarget(undefined)
      await openDetail(detailId)
      await load()
    } catch (e) {
      message.error(platformErrorMessage(e))
    } finally {
      setActionBusy(false)
    }
  }

  const revokeNodes = () => {
    if (!detail) return
    Modal.confirm({
      title: `吊销团队 ${detail.team.name} 的全部节点？`,
      content: '将删除该团队所有网络的节点、路由、known_peers、节点配置与 enroll token；网关需重新入网。',
      okText: '吊销',
      okButtonProps: { danger: true },
      onOk: async () => {
        setActionBusy(true)
        try {
          const res = await platformApi<{ revoked: number }>(
            `/v1/platform/teams/${detail.team.id}/revoke-nodes`,
            { method: 'POST' },
          )
          message.success(`已吊销 ${res.revoked ?? 0} 个节点`)
          await openDetail(detail.team.id)
          await load()
        } catch (e) {
          message.error(platformErrorMessage(e))
          throw e
        } finally {
          setActionBusy(false)
        }
      },
    })
  }

  const applySearch = (value: string) => {
    setPage(1)
    setQuery(value.trim())
    setSearch(value.trim())
    if (query === value.trim() && page === 1) void load()
  }

  const openToggle = (team: PlatformTeam) => {
    setToggle({ team, suspend: !team.suspended })
    setReason('')
    setToggleErr('')
  }

  const submitToggle = async () => {
    if (!toggle) return
    setToggleBusy(true)
    setToggleErr('')
    try {
      await platformApi(`/v1/platform/teams/${toggle.team.id}/suspended`, {
        method: 'PUT',
        body: JSON.stringify({
          suspended: toggle.suspend,
          ...(reason.trim() ? { reason: reason.trim() } : {}),
        }),
      })
      message.success(
        toggle.suspend
          ? '团队已停用；成员会话、团队 API Token 与全部邀请已撤销'
          : '团队已恢复',
      )
      setToggle(null)
      void load()
      if (detailId === toggle.team.id) void openDetail(toggle.team.id)
    } catch (e) {
      setToggleErr(platformErrorMessage(e))
    } finally {
      setToggleBusy(false)
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        团队
      </Typography.Title>
      <div className="kicker" style={{ marginBottom: 12 }}>
        停用团队会立即撤销该团队的成员会话、团队 API Token 与全部邀请（含未使用）；团队数据保留，恢复后成员需重新登录。
      </div>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Card
        size="small"
        title="全部团队"
        extra={
          <Space wrap>
            <Select<SuspendedFilter>
              value={suspended}
              onChange={(v) => {
                setSuspended(v)
                setPage(1)
              }}
              style={{ width: 130 }}
              options={[
                { value: '', label: '全部状态' },
                { value: 'false', label: '正常' },
                { value: 'true', label: '已停用' },
              ]}
            />
            <Input.Search
              allowClear
              placeholder="团队名称或 slug"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onSearch={applySearch}
              style={{ width: 240 }}
            />
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
              刷新
            </Button>
          </Space>
        }
      >
        <Table<PlatformTeam>
          rowKey="id"
          size="small"
          loading={loading}
          dataSource={teams}
          locale={{ emptyText: <div className="kicker">暂无匹配团队</div> }}
          pagination={{
            current: page,
            pageSize,
            total,
            showSizeChanger: true,
            pageSizeOptions: [10, 20, 50, 100],
            showTotal: (t) => `共 ${t} 个团队`,
            onChange: (p, size) => {
              if (size !== pageSize) {
                setPageSize(size)
                setPage(1)
              } else {
                setPage(p)
              }
            },
          }}
          columns={[
            {
              title: '团队',
              dataIndex: 'name',
              render: (_: string, r) => (
                <div>
                  <div>
                    {r.name}{' '}
                    <Tag>{r.kind === 'personal' ? '个人' : '团队'}</Tag>
                  </div>
                  <div className="kicker mono">
                    #{r.id} · {r.slug}
                  </div>
                </div>
              ),
            },
            {
              title: '所有者',
              dataIndex: 'owner_username',
              render: (v: string) => v || <span className="kicker">—</span>,
            },
            { title: '成员', dataIndex: 'member_count', width: 80 },
            { title: '组网', dataIndex: 'network_count', width: 80 },
            {
              title: '状态',
              dataIndex: 'suspended',
              render: (v: boolean, r) =>
                v ? (
                  <Tooltip title={r.suspended_reason || '未记录原因'}>
                    <Tag color="red">已停用</Tag>
                    {r.suspended_at && (
                      <div className="kicker">{fmtTime(r.suspended_at)}</div>
                    )}
                  </Tooltip>
                ) : (
                  <Tag color="green">正常</Tag>
                ),
            },
            {
              title: '操作',
              key: 'ops',
              align: 'right',
              render: (_, r) => (
                <Space size={0}>
                  <Button type="link" size="small" onClick={() => void openDetail(r.id)}>
                    详情
                  </Button>
                  <Button
                    type="link"
                    size="small"
                    danger={!r.suspended}
                    onClick={() => openToggle(r)}
                  >
                    {r.suspended ? '恢复' : '停用'}
                  </Button>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title={toggle?.suspend ? '停用团队' : '恢复团队'}
        open={toggle !== null}
        onOk={() => void submitToggle()}
        confirmLoading={toggleBusy}
        onCancel={() => {
          if (!toggleBusy) setToggle(null)
        }}
        okText={toggle?.suspend ? '停用' : '恢复'}
        okButtonProps={{ danger: toggle?.suspend }}
        cancelText="取消"
        destroyOnHidden
      >
        {toggle && (
          <>
            <p style={{ marginTop: 0 }}>
              目标团队：<b>{toggle.team.name}</b>
              <span className="kicker">（#{toggle.team.id} · {toggle.team.slug}）</span>
            </p>
            {toggle.suspend ? (
              <Alert
                type="warning"
                showIcon
                message="停用将立即撤销该团队的全部访问凭据"
                description="包括成员在该团队的会话、团队 API Token 以及全部邀请（含未使用）。团队数据保留，可随时恢复。"
                style={{ marginBottom: 12 }}
              />
            ) : (
              <Alert
                type="info"
                showIcon
                message="恢复后团队可正常使用；此前被撤销的会话、令牌与邀请不会恢复。"
                style={{ marginBottom: 12 }}
              />
            )}
            {toggleErr && <Alert type="error" showIcon message={toggleErr} style={{ marginBottom: 12 }} />}
            <div className="kicker" style={{ marginBottom: 4 }}>
              原因（可选，写入平台审计）
            </div>
            <Input.TextArea
              rows={3}
              maxLength={500}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={toggle.suspend ? '例如：欠费 / 违规使用 / 安全事件处置' : '例如：已完成整改，恢复服务'}
            />
          </>
        )}
      </Modal>

      <Drawer
        title="团队详情"
        width={760}
        open={detailId !== null}
        onClose={() => setDetailId(null)}
        destroyOnHidden
      >
        {detailErr && <Alert type="error" showIcon message={detailErr} style={{ marginBottom: 12 }} />}
        {detailLoading && <div className="kicker">加载中…</div>}
        {detail && (
          <>
            <Descriptions column={2} size="small" bordered style={{ marginBottom: 16 }}>
              <Descriptions.Item label="团队 ID">{detail.team.id}</Descriptions.Item>
              <Descriptions.Item label="名称">{detail.team.name}</Descriptions.Item>
              <Descriptions.Item label="Slug">{detail.team.slug}</Descriptions.Item>
              <Descriptions.Item label="类型">
                {detail.team.kind === 'personal' ? '个人' : '团队'}
              </Descriptions.Item>
              <Descriptions.Item label="所有者">{detail.team.owner_username || '—'}</Descriptions.Item>
              <Descriptions.Item label="状态">
                {detail.team.suspended ? <Tag color="red">已停用</Tag> : <Tag color="green">正常</Tag>}
              </Descriptions.Item>
              <Descriptions.Item label="成员数">{detail.team.member_count}</Descriptions.Item>
              <Descriptions.Item label="组网数">{detail.team.network_count}</Descriptions.Item>
              {detail.team.suspended && (
                <>
                  <Descriptions.Item label="停用时间">
                    {detail.team.suspended_at ? fmtTime(detail.team.suspended_at) : '—'}
                  </Descriptions.Item>
                  <Descriptions.Item label="停用原因">
                    {detail.team.suspended_reason || '—'}
                  </Descriptions.Item>
                </>
              )}
            </Descriptions>

            <Card size="small" title="平台处置" style={{ marginBottom: 16 }}>
              <Space wrap>
                <Select
                  style={{ minWidth: 220 }}
                  placeholder="选择新主管理员（团队成员）"
                  value={transferTarget}
                  onChange={setTransferTarget}
                  options={detail.members
                    .filter((m) => m.role !== 'owner' && !m.disabled)
                    .map((m) => ({ value: m.user_id, label: `${m.username}（${roleLabel(m.role)}）` }))}
                />
                <Button
                  type="primary"
                  disabled={!transferTarget || actionBusy}
                  loading={actionBusy}
                  onClick={() => void transferOwner()}
                >
                  移交主管理员
                </Button>
                <Button danger disabled={actionBusy} loading={actionBusy} onClick={revokeNodes}>
                  吊销全部节点
                </Button>
              </Space>
              <div className="kicker" style={{ marginTop: 8 }}>
                停用团队仅控制面生效；需要立即断流时使用“吊销全部节点”。
              </div>
            </Card>

            <Typography.Title level={5}>成员</Typography.Title>
            <Table<PlatformTeamMember>
              rowKey="user_id"
              size="small"
              pagination={false}
              dataSource={detail.members}
              locale={{ emptyText: <div className="kicker">暂无成员</div> }}
              columns={[
                { title: '用户 ID', dataIndex: 'user_id', width: 90 },
                { title: '用户名', dataIndex: 'username' },
                {
                  title: '邮箱',
                  dataIndex: 'email',
                  render: (v: string) => v || <span className="kicker">—</span>,
                },
                {
                  title: '角色',
                  dataIndex: 'role',
                  width: 110,
                  render: (v: TeamRole) => roleLabel(v),
                },
                {
                  title: '状态',
                  dataIndex: 'disabled',
                  width: 90,
                  render: (v: boolean) => (v ? <Tag color="red">已禁用</Tag> : <Tag color="green">正常</Tag>),
                },
                {
                  title: '加入时间',
                  dataIndex: 'joined_at',
                  render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
                },
              ]}
            />

            <Typography.Title level={5} style={{ marginTop: 20 }}>
              组网
            </Typography.Title>
            <Table<PlatformNetwork>
              rowKey="id"
              size="small"
              pagination={false}
              dataSource={detail.networks}
              locale={{ emptyText: <div className="kicker">暂无组网</div> }}
              columns={[
                {
                  title: '组网 ID',
                  dataIndex: 'id',
                  render: (v: string) => <span className="mono">{v}</span>,
                },
                { title: '名称', dataIndex: 'name' },
                {
                  title: '配置版本',
                  dataIndex: 'config_revision',
                  width: 100,
                },
                {
                  title: '创建时间',
                  dataIndex: 'created_at',
                  render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
                },
              ]}
            />
          </>
        )}
      </Drawer>
    </>
  )
}
