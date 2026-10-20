import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { PlusOutlined } from '@ant-design/icons'
import { api } from '../api'
import {
  inviteCreateErrorMessage,
  inviteLink,
  inviteRoleOptions,
  MAX_INVITE_USES,
  MAX_PENDING_INVITES,
  roleLabel,
} from '../auth-utils'
import type { CreateInvitePayload, TeamInvite, TeamRole } from '../types'
import { fmtTime } from '../utils'

interface Props {
  teamId: number
  role: TeamRole | null
}

interface Fields {
  role: TeamRole
  uses?: number | null
  ttl_sec: number
}

const TTL_OPTIONS = [
  { value: 86400, label: '1 天' },
  { value: 604800, label: '7 天（默认）' },
  { value: 2592000, label: '30 天' },
]

interface CreatedInvite {
  invite: TeamInvite
  url: string
}

export default function TeamInvites({ teamId, role }: Props) {
  const assignable = inviteRoleOptions(role)
  const [invites, setInvites] = useState<TeamInvite[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)
  const [createBusy, setCreateBusy] = useState(false)
  const [createErr, setCreateErr] = useState('')
  const [created, setCreated] = useState<CreatedInvite | null>(null)
  const [form] = Form.useForm<Fields>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ invites?: TeamInvite[] }>(`/v1/teams/${teamId}/invites`)
      setInvites(res.invites ?? [])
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

  const openCreate = () => {
    form.resetFields()
    form.setFieldsValue({ role: assignable[0], uses: 1, ttl_sec: 604800 })
    setCreateErr('')
    setCreateOpen(true)
  }

  const create = async () => {
    if (assignable.length === 0) {
      setCreateErr('当前角色无权创建邀请')
      return
    }
    const v = await form.validateFields()
    setCreateBusy(true)
    setCreateErr('')
    try {
      const body: CreateInvitePayload = {
        role: v.role as CreateInvitePayload['role'],
        uses: typeof v.uses === 'number' && v.uses > 0 ? v.uses : 1,
        ttl_sec: v.ttl_sec,
      }
      const res = await api<{ invite: TeamInvite; token: string }>(
        `/v1/teams/${teamId}/invites`,
        { method: 'POST', body: JSON.stringify(body) },
      )
      setCreateOpen(false)
      setCreated({ invite: res.invite, url: inviteLink(res.token, window.location.origin) })
      message.success('邀请已创建')
      void load()
    } catch (e) {
      setCreateErr(inviteCreateErrorMessage(e))
    } finally {
      setCreateBusy(false)
    }
  }

  const revoke = async (inv: TeamInvite) => {
    try {
      await api(`/v1/teams/${teamId}/invites/${encodeURIComponent(String(inv.id))}`, {
        method: 'DELETE',
      })
      message.success('已吊销邀请')
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <div className="kicker" style={{ marginBottom: 12 }}>
        邀请链接使用 <code>/invite#token</code>（令牌位于 fragment，不会进入访问日志）；
        角色上限：主管理员可授管理员/运维/只读，管理员仅可授运维/只读，邀请不可授主管理员。
        待用邀请最多 {MAX_PENDING_INVITES} 个。
      </div>
      <Table<TeamInvite>
        rowKey="id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={invites}
        locale={{ emptyText: <div className="kicker">暂无待用邀请</div> }}
        columns={[
          {
            title: '角色',
            dataIndex: 'role',
            width: 100,
            render: (v: TeamRole) =>
              v === 'admin' ? <Tag color="blue">管理员</Tag> : v === 'operator' ? <Tag>运维</Tag> : <Tag>只读</Tag>,
          },
          {
            title: '剩余次数',
            dataIndex: 'uses_left',
            width: 110,
            render: (v: number) => (v > 0 ? `${v}` : <Tag color="red">已用尽</Tag>),
          },
          {
            title: '有效期至',
            dataIndex: 'expires_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: '创建者',
            dataIndex: 'created_by_username',
            render: (_: string | undefined, r: TeamInvite) =>
              r.created_by_username ? (
                <span>{r.created_by_username}</span>
              ) : r.created_by ? (
                <span className="kicker">用户 #{r.created_by}</span>
              ) : (
                <span className="kicker">—</span>
              ),
          },
          {
            title: '创建时间',
            dataIndex: 'created_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: '',
            key: 'ops',
            align: 'right',
            render: (_, r) => (
              <Popconfirm
                title="吊销该邀请链接？已加入的成员不受影响"
                okText="吊销"
                cancelText="取消"
                onConfirm={() => void revoke(r)}
              >
                <Button type="link" size="small" danger>
                  吊销
                </Button>
              </Popconfirm>
            ),
          },
        ]}
      />
      <div style={{ marginTop: 12 }}>
        <Button
          type="primary"
          size="small"
          icon={<PlusOutlined />}
          disabled={assignable.length === 0}
          onClick={openCreate}
        >
          创建邀请链接
        </Button>
      </div>

      <Modal
        title="创建邀请链接"
        open={createOpen}
        onOk={() => void create()}
        confirmLoading={createBusy}
        onCancel={() => setCreateOpen(false)}
        okText="创建"
        cancelText="取消"
        destroyOnHidden
      >
        <p className="kicker" style={{ marginTop: 0 }}>
          创建后明文链接仅显示一次；对方需先登录（saas 可注册并验证邮箱）再打开链接。
        </p>
        {createErr && <Alert type="error" showIcon message={createErr} style={{ marginBottom: 12 }} />}
        <Form form={form} layout="vertical" requiredMark={false} preserve={false}>
          <Form.Item label="邀请角色" name="role" rules={[{ required: true, message: '请选择角色' }]}>
            <Select
              options={assignable.map((r) => ({
                value: r,
                label: `${roleLabel(r)}${r === 'admin' ? '（可管理邀请与审计，不能管理成员）' : ''}`,
              }))}
            />
          </Form.Item>
          <Form.Item
            label={`使用次数（1–${MAX_INVITE_USES}）`}
            name="uses"
            extra={`默认 1；每次成功加入消耗一次，最多 ${MAX_INVITE_USES} 次`}
            rules={[{ required: true, message: '请输入使用次数' }]}
          >
            <InputNumber min={1} max={MAX_INVITE_USES} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item label="有效期" name="ttl_sec" rules={[{ required: true }]}>
            <Select options={TTL_OPTIONS} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="邀请链接已创建"
        open={created !== null}
        onCancel={() => setCreated(null)}
        footer={<Button onClick={() => setCreated(null)}>关闭</Button>}
        width={560}
      >
        <Alert
          type="warning"
          showIcon
          message="明文链接仅显示这一次"
          description="关闭后无法再次查看，请立即复制并通过安全渠道发送给对方。"
          style={{ marginBottom: 12 }}
        />
        {created && (
          <>
            <Space direction="vertical" size={4} style={{ width: '100%', marginBottom: 12 }}>
              <span className="kicker">
                角色：{roleLabel(created.invite.role)} · 剩余次数：
                {created.invite.uses_left > 0 ? created.invite.uses_left : '已用尽'} · 有效期至：
                {fmtTime(created.invite.expires_at)}
              </span>
              <Typography.Paragraph
                className="mono"
                copyable={{ text: created.url }}
                style={{ marginBottom: 0, wordBreak: 'break-all' }}
              >
                {created.url}
              </Typography.Paragraph>
            </Space>
            <Typography.Text type="secondary" className="kicker">
              邀请链接形如 <code>/invite#token</code>；令牌在 # 之后，不会发送到服务端日志。
            </Typography.Text>
          </>
        )}
      </Modal>
    </>
  )
}
