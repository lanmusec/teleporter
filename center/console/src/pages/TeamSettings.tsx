import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import { PlusOutlined } from '@ant-design/icons'
import { api } from '../api'
import { useAuth } from '../auth'
import { canAdmin, isCurrentMember, normalizeMember, roleLabel, type RawTeamMember } from '../auth-utils'
import TeamAudit from '../components/TeamAudit'
import TeamInvites from '../components/TeamInvites'
import TeamPeerings from '../components/TeamPeerings'
import { fmtTime } from '../utils'
import type { AuthResponse, PrivateUser, Team, TeamMember, TeamRole } from '../types'

const ASSIGNABLE_ROLES: TeamRole[] = ['admin', 'operator', 'viewer']
const MAX_TEAMS = 3

function RoleTag({ role }: { role: TeamRole }) {
  if (role === 'owner') return <Tag color="gold">主管理员</Tag>
  if (role === 'admin') return <Tag color="blue">管理员</Tag>
  if (role === 'operator') return <Tag>运维</Tag>
  return <Tag>只读</Tag>
}

interface CreateUserFields {
  username: string
  email?: string
  password: string
  role: TeamRole
}

interface ResetPasswordFields {
  password: string
  confirm: string
}

export default function TeamSettings() {
  const { activeTeam, role, user, teams, methods, refresh, switchTeam } = useAuth()
  const nav = useNavigate()
  const teamId = activeTeam?.id
  const isOwner = role === 'owner'
  const isAdmin = canAdmin(role)
  const isPrivateMode = methods?.deployment_mode === 'private'
  const isSaaS = methods?.deployment_mode === 'saas'
  const teamLimitReached = teams.length >= MAX_TEAMS

  const [members, setMembers] = useState<TeamMember[]>([])
  const [membersErr, setMembersErr] = useState('')
  const [membersLoading, setMembersLoading] = useState(true)

  const [transferOpen, setTransferOpen] = useState(false)
  const [transferTarget, setTransferTarget] = useState<number | undefined>()
  const [transferBusy, setTransferBusy] = useState(false)
  const [transferErr, setTransferErr] = useState('')

  const [users, setUsers] = useState<PrivateUser[]>([])
  const [usersErr, setUsersErr] = useState('')
  const [usersLoading, setUsersLoading] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [createBusy, setCreateBusy] = useState(false)
  const [createErr, setCreateErr] = useState('')
  const [createForm] = Form.useForm<CreateUserFields>()

  const [resetUser, setResetUser] = useState<PrivateUser | null>(null)
  const [resetBusy, setResetBusy] = useState(false)
  const [resetErr, setResetErr] = useState('')
  const [resetForm] = Form.useForm<ResetPasswordFields>()

  const [createTeamOpen, setCreateTeamOpen] = useState(false)
  const [createTeamBusy, setCreateTeamBusy] = useState(false)
  const [createTeamErr, setCreateTeamErr] = useState('')
  const [createTeamForm] = Form.useForm<{ name: string }>()

  const showUserMgmt = isPrivateMode && isOwner

  const loadMembers = useCallback(async () => {
    if (!teamId) return
    setMembersLoading(true)
    try {
      const res = await api<{ members?: RawTeamMember[] } | RawTeamMember[]>(
        `/v1/teams/${teamId}/members`,
      )
      const list = Array.isArray(res) ? res : (res.members ?? [])
      setMembers(list.map(normalizeMember))
      setMembersErr('')
    } catch (e) {
      setMembersErr((e as Error).message)
    } finally {
      setMembersLoading(false)
    }
  }, [teamId])

  useEffect(() => {
    void loadMembers()
  }, [loadMembers])

  const loadUsers = useCallback(async () => {
    if (!showUserMgmt) return
    setUsersLoading(true)
    try {
      const res = await api<{ users?: PrivateUser[] } | PrivateUser[]>('/v1/users')
      setUsers(Array.isArray(res) ? res : (res.users ?? []))
      setUsersErr('')
    } catch (e) {
      setUsersErr((e as Error).message)
    } finally {
      setUsersLoading(false)
    }
  }, [showUserMgmt])

  useEffect(() => {
    void loadUsers()
  }, [loadUsers])

  const changeRole = async (m: TeamMember, next: TeamRole) => {
    if (!teamId || m.role === next) return
    try {
      await api(`/v1/teams/${teamId}/members/${m.user_id}`, {
        method: 'PUT',
        body: JSON.stringify({ role: next }),
      })
      message.success(`已将 ${m.username} 设为${next === 'admin' ? '管理员' : next === 'operator' ? '运维' : '只读'}`)
      void loadMembers()
    } catch (e) {
      message.error((e as Error).message)
      void loadMembers()
    }
  }

  const removeMember = async (m: TeamMember) => {
    if (!teamId) return
    const self = isCurrentMember(m, user)
    // 自助退出时以会话用户 ID 为准，避免成员形状缺 ID 时拼出 /members/0。
    const targetId = self ? user?.id : m.user_id
    if (!targetId) {
      message.error('无法识别该成员')
      return
    }
    try {
      await api(`/v1/teams/${teamId}/members/${targetId}`, { method: 'DELETE' })
      if (!self) {
        message.success(`已将 ${m.username} 移出团队`)
        void loadMembers()
        return
      }
      message.success('已退出团队')
      let me: AuthResponse | null = null
      try {
        me = await refresh()
      } catch {
        // 后端可能已清空会话；RequireAuth 会按登录态跳转。
      }
      if (me && (me.teams?.length ?? 0) > 0) nav('/networks', { replace: true })
      else nav('/login', { replace: true })
    } catch (e) {
      // 私有部署若拒绝离开唯一团队，按后端错误提示（不隐藏操作）。
      message.error((e as Error).message)
    }
  }

  const createTeam = async () => {
    if (teamLimitReached) {
      setCreateTeamErr(`每个账号最多 ${MAX_TEAMS} 个团队（含个人空间）`)
      return
    }
    const v = await createTeamForm.validateFields()
    const known = new Set(teams.map((t) => t.id))
    setCreateTeamBusy(true)
    setCreateTeamErr('')
    try {
      const res = await api<AuthResponse>('/v1/teams', {
        method: 'POST',
        body: JSON.stringify({ name: v.name.trim() }),
      })
      // 后端建队后会自动切到新团队；若未切换，则从团队列表差集找出新团队。
      const created: Team | undefined =
        res.active_team && !known.has(res.active_team.id)
          ? res.active_team
          : (res.teams ?? []).find((t) => !known.has(t.id))
      if (!created) throw new Error('团队已创建，但无法确定新团队，请刷新页面')
      await switchTeam(created.id)
      message.success(`团队 ${created.name} 已创建`)
      setCreateTeamOpen(false)
      createTeamForm.resetFields()
      nav('/networks', { replace: true })
    } catch (e) {
      setCreateTeamErr((e as Error).message)
      // 建队可能已成功而切换失败：刷新团队列表，便于手动切换。
      void refresh().catch(() => undefined)
    } finally {
      setCreateTeamBusy(false)
    }
  }

  const transfer = async () => {
    if (!teamId || !transferTarget) {
      setTransferErr('请选择接收主管理员身份的成员')
      return
    }
    setTransferBusy(true)
    setTransferErr('')
    try {
      await api(`/v1/teams/${teamId}/transfer-owner`, {
        method: 'POST',
        body: JSON.stringify({ user_id: transferTarget }),
      })
      message.success('主管理员已移交，你现在的角色为管理员')
      setTransferOpen(false)
      setTransferTarget(undefined)
      try {
        await refresh()
      } catch {
        // ignore
      }
      void loadMembers()
    } catch (e) {
      setTransferErr((e as Error).message)
    } finally {
      setTransferBusy(false)
    }
  }

  const createUser = async () => {
    const v = await createForm.validateFields()
    setCreateBusy(true)
    setCreateErr('')
    try {
      await api('/v1/users', {
        method: 'POST',
        body: JSON.stringify({
          username: v.username,
          password: v.password,
          role: v.role,
          ...(v.email ? { email: v.email } : {}),
        }),
      })
      message.success('用户已创建；首次登录须修改初始密码')
      setCreateOpen(false)
      createForm.resetFields()
      void loadUsers()
      void loadMembers()
    } catch (e) {
      setCreateErr((e as Error).message)
    } finally {
      setCreateBusy(false)
    }
  }

  const resetPassword = async () => {
    if (!resetUser) return
    const v = await resetForm.validateFields()
    setResetBusy(true)
    setResetErr('')
    try {
      await api(`/v1/users/${resetUser.id}/password`, {
        method: 'PUT',
        body: JSON.stringify({ password: v.password }),
      })
      message.success('密码已重置；该用户全部会话与 API Token 已失效')
      setResetUser(null)
      resetForm.resetFields()
      void loadUsers()
    } catch (e) {
      setResetErr((e as Error).message)
    } finally {
      setResetBusy(false)
    }
  }

  const toggleDisabled = async (u: PrivateUser) => {
    try {
      await api(`/v1/users/${u.id}/disabled`, {
        method: 'PUT',
        body: JSON.stringify({ disabled: !u.disabled }),
      })
      message.success(u.disabled ? `已启用 ${u.username}` : `已禁用 ${u.username}`)
      void loadUsers()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  // 私有部署兜底：关闭目标用户 TOTP、清空恢复码并撤销其全部会话。
  const resetTOTP = async (u: PrivateUser) => {
    try {
      await api(`/v1/users/${u.id}/totp`, { method: 'PUT', body: JSON.stringify({}) })
      message.success(`已重置 ${u.username} 的 TOTP；恢复码已清空，其全部会话已撤销`)
      void loadUsers()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const transferCandidates = members.filter(
    (m) => !isCurrentMember(m, user) && m.role !== 'owner' && !m.disabled,
  )

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 12, marginBottom: 16 }}>
        <Typography.Title level={4} style={{ margin: 0, flex: 1 }}>
          团队设置
          {activeTeam && (
            <span className="kicker" style={{ marginLeft: 8, fontWeight: 400 }}>
              {activeTeam.name} · {activeTeam.kind === 'personal' ? '个人空间' : '团队'} · {roleLabel(role)}
            </span>
          )}
        </Typography.Title>
        {isSaaS && (
          <Tooltip title={teamLimitReached ? `每个账号最多 ${MAX_TEAMS} 个团队（含个人空间）` : undefined}>
            <span>
              <Button
                type="primary"
                size="small"
                icon={<PlusOutlined />}
                disabled={teamLimitReached}
                onClick={() => {
                  createTeamForm.resetFields()
                  setCreateTeamErr('')
                  setCreateTeamOpen(true)
                }}
              >
                新建团队
              </Button>
            </span>
          </Tooltip>
        )}
      </div>

      {!isOwner && (
        <Alert
          type="info"
          showIcon
          message="仅主管理员可管理成员角色、移除成员与移交主管理员；你可以在成员列表自助退出团队。"
          style={{ marginBottom: 16 }}
        />
      )}

      <Card
        size="small"
        title="成员"
        style={{ marginBottom: 16 }}
        extra={
          isOwner && transferCandidates.length > 0 ? (
            <Button
              size="small"
              onClick={() => {
                setTransferTarget(undefined)
                setTransferErr('')
                setTransferOpen(true)
              }}
            >
              移交主管理员
            </Button>
          ) : undefined
        }
      >
        {membersErr && <Alert type="error" showIcon message={membersErr} style={{ marginBottom: 12 }} />}
        <Table<TeamMember>
          rowKey="user_id"
          size="small"
          pagination={false}
          loading={membersLoading}
          dataSource={members}
          columns={[
            {
              title: '成员',
              dataIndex: 'username',
              render: (v: string, r) => (
                <Space size={6}>
                  <span>{v}</span>
                  {isCurrentMember(r, user) && <Tag>你</Tag>}
                  {r.disabled && <Tag color="red">已禁用</Tag>}
                  {r.email && <span className="kicker">{r.email}</span>}
                </Space>
              ),
            },
            {
              title: '角色',
              dataIndex: 'role',
              width: 170,
              render: (v: TeamRole, r) => {
                // 主管理员不可降级：仅显示标签，不提供角色选择。
                if (v === 'owner' || !isOwner) return <RoleTag role={v} />
                return (
                  <Select<TeamRole>
                    size="small"
                    value={v}
                    style={{ width: 130 }}
                    options={ASSIGNABLE_ROLES.map((x) => ({ value: x, label: <RoleTag role={x} /> }))}
                    onChange={(next) => void changeRole(r, next)}
                  />
                )
              },
            },
            {
              title: '加入时间',
              dataIndex: 'joined_at',
              render: (v?: string) => (v ? <span className="kicker">{fmtTime(v)}</span> : <span className="kicker">—</span>),
            },
            {
              title: '',
              key: 'ops',
              align: 'right',
              render: (_, r) => {
                // 主管理员行不出现移除/降级操作；须先移交主管理员。
                if (r.role === 'owner') return null
                const self = isCurrentMember(r, user)
                // 非主管理员只能自助退出，不能移除他人。
                if (!self && !isOwner) return null
                return (
                  <Popconfirm
                    title={
                      self
                        ? '退出该团队？（如需恢复须重新被邀请）'
                        : `将 ${r.username} 移出团队？其会话、API Token 与创建的 enroll token 将被撤销`
                    }
                    okText={self ? '退出' : '移除'}
                    cancelText="取消"
                    onConfirm={() => void removeMember(r)}
                  >
                    <Button type="link" size="small" danger>
                      {self ? '退出团队' : '移除'}
                    </Button>
                  </Popconfirm>
                )
              },
            },
          ]}
        />
      </Card>

      {showUserMgmt && (
        <Card
          size="small"
          title="用户管理（私有部署）"
          extra={
            <Space>
              <Button size="small" onClick={() => void loadUsers()}>
                刷新
              </Button>
              <Button
                type="primary"
                size="small"
                onClick={() => {
                  createForm.resetFields()
                  setCreateErr('')
                  setCreateOpen(true)
                }}
              >
                创建用户
              </Button>
            </Space>
          }
        >
          {usersErr && <Alert type="error" showIcon message={usersErr} style={{ marginBottom: 12 }} />}
          <Table<PrivateUser>
            rowKey="id"
            size="small"
            pagination={false}
            loading={usersLoading}
            dataSource={users}
            columns={[
              { title: '用户名', dataIndex: 'username' },
              {
                title: '邮箱',
                dataIndex: 'email',
                render: (v?: string) => v || <span className="kicker">—</span>,
              },
              { title: '角色', dataIndex: 'role', render: (v: TeamRole) => <RoleTag role={v} /> },
              {
                title: '状态',
                dataIndex: 'disabled',
                render: (v: boolean) => (v ? <Tag color="red">已禁用</Tag> : <Tag color="green">正常</Tag>),
              },
              {
                title: '',
                key: 'ops',
                align: 'right',
                render: (_, u) => {
                  if (u.role === 'owner') return <span className="kicker">主管理员不可禁用</span>
                  return (
                    <Space>
                      <Button
                        type="link"
                        size="small"
                        onClick={() => {
                          resetForm.resetFields()
                          setResetErr('')
                          setResetUser(u)
                        }}
                      >
                        重置密码
                      </Button>
                      <Popconfirm
                        title={`重置 ${u.username} 的 TOTP？将关闭其双因素认证、清空恢复码并撤销其全部会话`}
                        okText="重置"
                        cancelText="取消"
                        onConfirm={() => void resetTOTP(u)}
                      >
                        <Button type="link" size="small">
                          重置 TOTP
                        </Button>
                      </Popconfirm>
                      <Popconfirm
                        title={u.disabled ? `启用 ${u.username}？` : `禁用 ${u.username}？其全部会话与 API Token 将立即失效`}
                        okText={u.disabled ? '启用' : '禁用'}
                        cancelText="取消"
                        onConfirm={() => void toggleDisabled(u)}
                      >
                        <Button type="link" size="small" danger={!u.disabled}>
                          {u.disabled ? '启用' : '禁用'}
                        </Button>
                      </Popconfirm>
                    </Space>
                  )
                },
              },
            ]}
          />
        </Card>
      )}

      {isAdmin && teamId && (
        <Tabs
          defaultActiveKey="invites"
          style={{ marginTop: 16 }}
          items={[
            {
              key: 'invites',
              label: '邀请',
              children: <TeamInvites teamId={teamId} role={role} />,
            },
            {
              key: 'audit',
              label: '审计',
              children: <TeamAudit teamId={teamId} />,
            },
            {
              key: 'peerings',
              label: '互联请求',
              children: <TeamPeerings teamId={teamId} role={role} />,
            },
          ]}
        />
      )}

      <Modal
        title="移交主管理员"
        open={transferOpen}
        onOk={() => void transfer()}
        confirmLoading={transferBusy}
        onCancel={() => setTransferOpen(false)}
        okText="确认移交"
        cancelText="取消"
      >
        <Alert
          type="warning"
          showIcon
          message="移交后你将成为管理员，仅新主管理员可再移交或管理成员。"
          style={{ marginBottom: 12 }}
        />
        {transferErr && <Alert type="error" showIcon message={transferErr} style={{ marginBottom: 12 }} />}
        <Select
          style={{ width: '100%' }}
          placeholder="选择本团队其他成员"
          value={transferTarget}
          onChange={setTransferTarget}
          options={transferCandidates.map((m) => ({
            value: m.user_id,
            label: `${m.username}（${m.role === 'admin' ? '管理员' : m.role === 'operator' ? '运维' : '只读'}）`,
          }))}
        />
      </Modal>

      {isSaaS && (
        <Modal
          title="新建团队"
          open={createTeamOpen}
          onOk={() => void createTeam()}
          confirmLoading={createTeamBusy}
          onCancel={() => setCreateTeamOpen(false)}
          okText="创建"
          cancelText="取消"
          destroyOnHidden
        >
          <p className="kicker" style={{ marginTop: 0 }}>
            创建后自动切换到新团队；每个账号最多 {MAX_TEAMS} 个团队（含个人空间）。
          </p>
          {createTeamErr && <Alert type="error" showIcon message={createTeamErr} style={{ marginBottom: 12 }} />}
          <Form form={createTeamForm} layout="vertical" requiredMark={false} preserve={false}>
            <Form.Item
              label="团队名称"
              name="name"
              rules={[
                { required: true, whitespace: true, message: '请输入团队名称' },
                { max: 64, message: '不能超过 64 个字符' },
              ]}
            >
              <Input placeholder="例如：生产环境" maxLength={64} autoComplete="off" />
            </Form.Item>
          </Form>
        </Modal>
      )}

      <Modal
        title="创建用户（私有部署）"
        open={createOpen}
        onOk={() => void createUser()}
        confirmLoading={createBusy}
        onCancel={() => setCreateOpen(false)}
        okText="创建"
        cancelText="取消"
      >
        <p className="kicker" style={{ marginTop: 0 }}>
          新用户首次登录须修改初始密码；不能创建主管理员。
        </p>
        {createErr && <Alert type="error" showIcon message={createErr} style={{ marginBottom: 12 }} />}
        <Form<CreateUserFields> form={createForm} layout="vertical" requiredMark={false} initialValues={{ role: 'operator' }}>
          <Form.Item label="用户名" name="username" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input autoComplete="off" />
          </Form.Item>
          <Form.Item label="邮箱（可选）" name="email" rules={[{ type: 'email', message: '邮箱格式不正确' }]}>
            <Input autoComplete="off" />
          </Form.Item>
          <Form.Item
            label="初始密码（至少 8 个字符）"
            name="password"
            rules={[
              { required: true, message: '请输入初始密码' },
              { min: 8, message: '至少 8 个字符' },
              { max: 72, message: '不能超过 72 字节' },
            ]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item label="角色" name="role" rules={[{ required: true }]}>
            <Select
              options={ASSIGNABLE_ROLES.map((r) => ({ value: r, label: <RoleTag role={r} /> }))}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={`重置密码 · ${resetUser?.username ?? ''}`}
        open={resetUser !== null}
        onOk={() => void resetPassword()}
        confirmLoading={resetBusy}
        onCancel={() => setResetUser(null)}
        okText="重置"
        cancelText="取消"
      >
        <p className="kicker" style={{ marginTop: 0 }}>
          重置后该用户全部会话与 API Token 立即失效，且首次登录须修改密码。
        </p>
        {resetErr && <Alert type="error" showIcon message={resetErr} style={{ marginBottom: 12 }} />}
        <Form<ResetPasswordFields> form={resetForm} layout="vertical" requiredMark={false}>
          <Form.Item
            label="新密码（至少 8 个字符）"
            name="password"
            rules={[
              { required: true, message: '请输入新密码' },
              { min: 8, message: '至少 8 个字符' },
            ]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item
            label="确认新密码"
            name="confirm"
            dependencies={['password']}
            rules={[
              { required: true, message: '请再次输入新密码' },
              ({ getFieldValue }) => ({
                validator(_, value) {
                  if (!value || getFieldValue('password') === value) return Promise.resolve()
                  return Promise.reject(new Error('两次输入不一致'))
                },
              }),
            ]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
        </Form>
      </Modal>
    </>
  )
}
