import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Descriptions,
  Drawer,
  Input,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { usePlatform } from '../../platform'
import { buildPlatformQuery, platformErrorMessage } from '../../platform-api'
import { roleLabel } from '../../auth-utils'
import type { PlatformUser, PlatformUserDetail, TeamRole } from '../../types'
import { fmtTime, relTime } from '../../utils'

interface ToggleTarget {
  user: PlatformUser
  disable: boolean
}

export default function PlatformUsersPage() {
  const { platformApi } = usePlatform()
  const [users, setUsers] = useState<PlatformUser[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const [toggle, setToggle] = useState<ToggleTarget | null>(null)
  const [reason, setReason] = useState('')
  const [toggleErr, setToggleErr] = useState('')
  const [toggleBusy, setToggleBusy] = useState(false)

  const [detailId, setDetailId] = useState<number | null>(null)
  const [detail, setDetail] = useState<PlatformUserDetail | null>(null)
  const [detailErr, setDetailErr] = useState('')
  const [detailLoading, setDetailLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const qs = buildPlatformQuery({
        query: query || undefined,
        limit: pageSize,
        offset: (page - 1) * pageSize,
      })
      const res = await platformApi<{ users: PlatformUser[]; total: number }>(
        `/v1/platform/users${qs}`,
      )
      setUsers(res.users ?? [])
      setTotal(res.total ?? 0)
      setErr('')
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [platformApi, query, page, pageSize])

  useEffect(() => {
    void load()
  }, [load])

  const applySearch = (value: string) => {
    setPage(1)
    setQuery(value.trim())
    setSearch(value.trim())
    if (query === value.trim() && page === 1) void load()
  }

  const openToggle = (user: PlatformUser) => {
    setToggle({ user, disable: !user.disabled })
    setReason('')
    setToggleErr('')
  }

  const submitToggle = async () => {
    if (!toggle) return
    setToggleBusy(true)
    setToggleErr('')
    try {
      await platformApi(`/v1/platform/users/${toggle.user.id}/disabled`, {
        method: 'PUT',
        body: JSON.stringify({
          disabled: toggle.disable,
          ...(reason.trim() ? { reason: reason.trim() } : {}),
        }),
      })
      message.success(
        toggle.disable
          ? '用户已禁用；其会话、API Token、创建的邀请/Enroll Token 已撤销'
          : '用户已启用',
      )
      setToggle(null)
      void load()
      if (detailId === toggle.user.id) void openDetail(toggle.user.id)
    } catch (e) {
      setToggleErr(platformErrorMessage(e))
    } finally {
      setToggleBusy(false)
    }
  }

  const revokeSessions = async (u: PlatformUser) => {
    try {
      await platformApi(`/v1/platform/users/${u.id}/sessions/revoke`, { method: 'POST' })
      message.success('已吊销该用户全部登录会话')
    } catch (e) {
      message.error(platformErrorMessage(e))
    }
  }

  const sendPasswordReset = async (u: PlatformUser) => {
    try {
      await platformApi(`/v1/platform/users/${u.id}/password-reset`, { method: 'POST' })
      message.success('密码重置请求已提交（仅对已启用且邮箱已验证的账号发信）')
    } catch (e) {
      message.error(platformErrorMessage(e))
    }
  }

  const openDetail = async (id: number) => {
    setDetailId(id)
    setDetail(null)
    setDetailErr('')
    setDetailLoading(true)
    try {
      setDetail(await platformApi<PlatformUserDetail>(`/v1/platform/users/${id}`))
    } catch (e) {
      setDetailErr(platformErrorMessage(e))
    } finally {
      setDetailLoading(false)
    }
  }

  const statusTags = (u: PlatformUser) => (
    <Space size={4} wrap>
      {u.disabled ? <Tag color="red">已禁用</Tag> : <Tag color="green">正常</Tag>}
      {u.platform_admin && <Tag color="purple">平台管理员</Tag>}
      {!u.email_verified && <Tag color="orange">邮箱未验证</Tag>}
      {u.must_change_password && <Tag color="orange">需修改密码</Tag>}
      {u.totp_enabled ? <Tag color="blue">TOTP</Tag> : <Tag>未启用 TOTP</Tag>}
    </Space>
  )

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        用户
      </Typography.Title>
      <div className="kicker" style={{ marginBottom: 12 }}>
        跨租户用户目录。禁用用户会立即撤销其全部会话与 API Token，并撤销其创建的 Enroll Token
        与邀请；团队所有者需先移交所有权。所有操作写入平台审计。
      </div>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Card
        size="small"
        title="全部用户"
        extra={
          <Space>
            <Input.Search
              allowClear
              placeholder="用户名或邮箱"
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
        <Table<PlatformUser>
          rowKey="id"
          size="small"
          loading={loading}
          dataSource={users}
          locale={{ emptyText: <div className="kicker">暂无匹配用户</div> }}
          pagination={{
            current: page,
            pageSize,
            total,
            showSizeChanger: true,
            pageSizeOptions: [10, 20, 50, 100],
            showTotal: (t) => `共 ${t} 人`,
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
              title: '用户',
              dataIndex: 'username',
              render: (_: string, r) => (
                <div>
                  <div>{r.username}</div>
                  <div className="kicker mono">#{r.id}</div>
                </div>
              ),
            },
            {
              title: '邮箱',
              dataIndex: 'email',
              render: (v: string) => v || <span className="kicker">—</span>,
            },
            {
              title: '状态',
              key: 'status',
              render: (_, r) => statusTags(r),
            },
            {
              title: '创建时间',
              dataIndex: 'created_at',
              render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
            },
            {
              title: '最近登录',
              dataIndex: 'last_login_at',
              render: (v?: string | null) =>
                v ? <span className="kicker">{relTime(v)}</span> : <span className="kicker">从未登录</span>,
            },
            {
              title: '操作',
              key: 'ops',
              align: 'right',
              render: (_, r) => (
                <Space size={0} wrap>
                  <Button type="link" size="small" onClick={() => void openDetail(r.id)}>
                    详情
                  </Button>
                  <Button type="link" size="small" danger={!r.disabled} onClick={() => openToggle(r)}>
                    {r.disabled ? '启用' : '禁用'}
                  </Button>
                  <Popconfirm
                    title={`向「${r.username}」发送密码重置邮件？`}
                    description="仅对已启用且邮箱已验证的账号发信；接口始终返回已受理。"
                    okText="发送"
                    cancelText="取消"
                    onConfirm={() => void sendPasswordReset(r)}
                  >
                    <Button type="link" size="small">
                      重置密码
                    </Button>
                  </Popconfirm>
                  <Popconfirm
                    title={`吊销「${r.username}」的全部会话？`}
                    description="该用户将被强制重新登录，API Token 不受影响。"
                    okText="吊销"
                    cancelText="取消"
                    onConfirm={() => void revokeSessions(r)}
                  >
                    <Button type="link" size="small">
                      吊销会话
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title={toggle?.disable ? '禁用用户' : '启用用户'}
        open={toggle !== null}
        onOk={() => void submitToggle()}
        confirmLoading={toggleBusy}
        onCancel={() => {
          if (!toggleBusy) setToggle(null)
        }}
        okText={toggle?.disable ? '禁用' : '启用'}
        okButtonProps={{ danger: toggle?.disable }}
        cancelText="取消"
        destroyOnHidden
      >
        {toggle && (
          <>
            <p style={{ marginTop: 0 }}>
              目标用户：<b>{toggle.user.username}</b>
              <span className="kicker">（#{toggle.user.id}）</span>
            </p>
            {toggle.disable ? (
              <Alert
                type="warning"
                showIcon
                message="禁用将立即撤销该用户全部会话与 API Token"
                description="同时撤销其创建的 Enroll Token 与邀请。若目标用户仍是团队所有者，需先移交所有权（409 owner_teams_require_transfer），或改为停用团队。平台管理员须先撤销平台权限。"
                style={{ marginBottom: 12 }}
              />
            ) : (
              <Alert
                type="info"
                showIcon
                message="启用后用户可重新登录；此前被撤销的会话与令牌不会恢复。"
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
              placeholder={toggle.disable ? '例如：违反使用政策 / 安全事件处置' : '例如：申诉通过，恢复账号'}
            />
          </>
        )}
      </Modal>

      <Drawer
        title="用户详情"
        width={680}
        open={detailId !== null}
        onClose={() => setDetailId(null)}
        destroyOnHidden
      >
        {detailErr && <Alert type="error" showIcon message={detailErr} style={{ marginBottom: 12 }} />}
        {detailLoading && <div className="kicker">加载中…</div>}
        {detail && (
          <>
            <Descriptions column={2} size="small" bordered style={{ marginBottom: 16 }}>
              <Descriptions.Item label="用户 ID">{detail.user.id}</Descriptions.Item>
              <Descriptions.Item label="用户名">{detail.user.username}</Descriptions.Item>
              <Descriptions.Item label="邮箱">{detail.user.email || '—'}</Descriptions.Item>
              <Descriptions.Item label="平台管理员">
                {detail.platform_admin ? <Tag color="purple">是</Tag> : '否'}
              </Descriptions.Item>
              <Descriptions.Item label="状态">
                {detail.user.disabled ? <Tag color="red">已禁用</Tag> : <Tag color="green">正常</Tag>}
              </Descriptions.Item>
              <Descriptions.Item label="邮箱验证">
                {detail.user.email_verified ? '已验证' : <Tag color="orange">未验证</Tag>}
              </Descriptions.Item>
              <Descriptions.Item label="TOTP">
                {detail.user.totp_enabled ? '已启用' : '未启用'}
              </Descriptions.Item>
              <Descriptions.Item label="需修改密码">
                {detail.user.must_change_password ? '是' : '否'}
              </Descriptions.Item>
              <Descriptions.Item label="创建时间">{fmtTime(detail.user.created_at)}</Descriptions.Item>
              <Descriptions.Item label="最近登录">
                {detail.user.last_login_at ? fmtTime(detail.user.last_login_at) : '从未登录'}
              </Descriptions.Item>
            </Descriptions>
            <Typography.Title level={5}>所属团队</Typography.Title>
            <Table
              rowKey="id"
              size="small"
              pagination={false}
              dataSource={detail.teams}
              locale={{ emptyText: <div className="kicker">不属于任何团队</div> }}
              columns={[
                { title: '团队', dataIndex: 'name' },
                {
                  title: '类型',
                  dataIndex: 'kind',
                  render: (v: string) => (v === 'personal' ? '个人' : '团队'),
                },
                {
                  title: '角色',
                  dataIndex: 'role',
                  render: (v: TeamRole) => roleLabel(v),
                },
                {
                  title: '状态',
                  dataIndex: 'suspended',
                  render: (v: boolean) => (v ? <Tag color="red">已停用</Tag> : <Tag color="green">正常</Tag>),
                },
                { title: '成员', dataIndex: 'member_count' },
                { title: '组网', dataIndex: 'network_count' },
              ]}
            />
          </>
        )}
      </Drawer>
    </>
  )
}
