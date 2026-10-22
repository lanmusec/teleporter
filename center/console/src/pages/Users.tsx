import { useCallback, useEffect, useState } from 'react'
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
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { api } from '../api'
import { useAuth } from '../auth'
import { apiErrorCode, roleLabel } from '../auth-utils'
import type { AdminUser, UserRole } from '../types'
import { fmtTime, relTime } from '../utils'

interface CreateFields {
  username: string
  password: string
  role: UserRole
}

interface ResetFields {
  password: string
  confirm: string
}

const USER_ERROR_TEXT: Record<string, string> = {
  last_admin: '至少保留一个启用的系统管理员',
  last_admin_required: '至少保留一个启用的系统管理员',
  last_system_admin: '至少保留一个启用的系统管理员',
  cannot_disable_last_admin: '至少保留一个启用的系统管理员',
  cannot_demote_last_admin: '至少保留一个启用的系统管理员',
  self_disable: '不能禁用当前登录账号',
  cannot_disable_self: '不能禁用当前登录账号',
  self_protected: '不能禁用当前登录账号',
  username_taken: '用户名已存在',
  user_exists: '用户名已存在',
  user_not_found: '用户不存在',
  not_found: '用户不存在',
  invalid_role: '角色无效',
  invalid_password: '密码不符合要求',
  forbidden: '仅系统管理员可管理用户',
}

function userErrorMessage(err: unknown): string {
  const code = apiErrorCode(err)
  const mapped = USER_ERROR_TEXT[code]
  if (mapped) return mapped
  // 后端 last-admin 相关 code 命名可能略有差异，按语义兜底。
  if (code.includes('last') && code.includes('admin')) return '至少保留一个启用的系统管理员'
  if (code.includes('self') && (code.includes('disable') || code.includes('demote'))) {
    return '不能禁用或降级当前登录账号'
  }
  return (err as Error)?.message || '操作失败'
}

function lastLoginText(v?: string | null): string {
  if (!v || v.startsWith('0001-01-01')) return '从未登录'
  return relTime(v)
}

export default function Users() {
  const { user, refresh } = useAuth()
  const [users, setUsers] = useState<AdminUser[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)
  const [creating, setCreating] = useState(false)
  const [createErr, setCreateErr] = useState('')
  const [resetTarget, setResetTarget] = useState<AdminUser | null>(null)
  const [resetting, setResetting] = useState(false)
  const [resetErr, setResetErr] = useState('')
  const [createForm] = Form.useForm<CreateFields>()
  const [resetForm] = Form.useForm<ResetFields>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ users: AdminUser[] }>('/v1/users')
      setUsers(res.users ?? [])
      setErr('')
    } catch (e) {
      setErr(userErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const openCreate = () => {
    createForm.resetFields()
    setCreateErr('')
    setCreateOpen(true)
  }

  const createUser = async () => {
    const v = await createForm.validateFields()
    setCreating(true)
    setCreateErr('')
    try {
      await api('/v1/users', {
        method: 'POST',
        body: JSON.stringify({ username: v.username.trim(), password: v.password, role: v.role }),
      })
      message.success(`用户 ${v.username.trim()} 已创建`)
      setCreateOpen(false)
      void load()
    } catch (e) {
      setCreateErr(userErrorMessage(e))
    } finally {
      setCreating(false)
    }
  }

  const openReset = (u: AdminUser) => {
    resetForm.resetFields()
    setResetErr('')
    setResetTarget(u)
  }

  const resetPassword = async () => {
    if (!resetTarget) return
    const v = await resetForm.validateFields()
    setResetting(true)
    setResetErr('')
    try {
      await api(`/v1/users/${resetTarget.id}/password`, {
        method: 'PUT',
        body: JSON.stringify({ password: v.password }),
      })
      message.success(
        `已重置 ${resetTarget.username} 的密码${resetTarget.id === user?.id ? '' : '；该用户下次登录须修改密码'}`,
      )
      setResetTarget(null)
      void load()
    } catch (e) {
      setResetErr(userErrorMessage(e))
    } finally {
      setResetting(false)
    }
  }

  const setDisabled = async (u: AdminUser, disabled: boolean) => {
    try {
      await api(`/v1/users/${u.id}/disabled`, {
        method: 'PUT',
        body: JSON.stringify({ disabled }),
      })
      message.success(disabled ? `已禁用用户 ${u.username}` : `已启用用户 ${u.username}`)
      void load()
      if (u.id === user?.id) void refresh()
    } catch (e) {
      message.error(userErrorMessage(e))
    }
  }

  const setRole = async (u: AdminUser, role: UserRole) => {
    if (role === u.role) return
    try {
      await api(`/v1/users/${u.id}/role`, {
        method: 'PUT',
        body: JSON.stringify({ role }),
      })
      message.success(`已将 ${u.username} 的角色调整为${roleLabel(role)}`)
      void load()
      if (u.id === user?.id) void refresh()
    } catch (e) {
      message.error(userErrorMessage(e))
      void load()
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        用户
      </Typography.Title>
      <div className="kicker" style={{ marginBottom: 12 }}>
        系统管理员可创建账号、重置密码、启用/禁用账号并调整全局角色。系统始终保留至少一个启用的
        管理员；禁用或降级最后一个管理员会被拒绝。账号恢复只能由管理员或离线 CLI 完成。
      </div>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card
        size="small"
        title="全部用户"
        extra={
          <Space>
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
              刷新
            </Button>
            <Button type="primary" size="small" icon={<PlusOutlined />} onClick={openCreate}>
              创建用户
            </Button>
          </Space>
        }
      >
        <Table<AdminUser>
          rowKey="id"
          size="small"
          loading={loading}
          dataSource={users}
          pagination={{ pageSize: 20, hideOnSinglePage: true }}
          locale={{ emptyText: <div className="kicker">暂无用户</div> }}
          columns={[
            {
              title: '用户',
              dataIndex: 'username',
              render: (_: string, r) => (
                <Space size={6}>
                  <span>{r.username}</span>
                  <span className="kicker mono">#{r.id}</span>
                  {r.id === user?.id && <Tag>当前</Tag>}
                </Space>
              ),
            },
            {
              title: '角色',
              dataIndex: 'role',
              width: 150,
              render: (v: UserRole, r) => (
                <Select<UserRole>
                  size="small"
                  value={v}
                  style={{ width: 130 }}
                  options={[
                    { value: 'admin', label: '系统管理员' },
                    { value: 'user', label: '普通用户' },
                  ]}
                  onChange={(role) => void setRole(r, role)}
                />
              ),
            },
            {
              title: '状态',
              key: 'status',
              render: (_, r) => (
                <Space size={4} wrap>
                  {r.disabled ? <Tag color="red">已禁用</Tag> : <Tag color="green">正常</Tag>}
                  {r.must_change_password && <Tag color="orange">需修改密码</Tag>}
                </Space>
              ),
            },
            {
              title: '创建时间',
              dataIndex: 'created_at',
              render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
            },
            {
              title: '最近登录',
              dataIndex: 'last_login_at',
              render: (v?: string | null) => <span className="kicker">{lastLoginText(v)}</span>,
            },
            {
              title: '操作',
              key: 'ops',
              align: 'right',
              render: (_, r) => (
                <Space size={0} wrap>
                  <Button type="link" size="small" onClick={() => openReset(r)}>
                    重置密码
                  </Button>
                  {r.id === user?.id ? (
                    <Tooltip title="不能禁用当前登录账号">
                      <Button type="link" size="small" disabled>
                        禁用
                      </Button>
                    </Tooltip>
                  ) : (
                    <Popconfirm
                      title={
                        r.disabled
                          ? `启用用户 ${r.username}？`
                          : `禁用用户 ${r.username}？其登录会话将被撤销。`
                      }
                      okText={r.disabled ? '启用' : '禁用'}
                      cancelText="取消"
                      okButtonProps={{ danger: !r.disabled }}
                      onConfirm={() => void setDisabled(r, !r.disabled)}
                    >
                      <Button type="link" size="small" danger={!r.disabled}>
                        {r.disabled ? '启用' : '禁用'}
                      </Button>
                    </Popconfirm>
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title="创建用户"
        open={createOpen}
        onOk={() => void createUser()}
        confirmLoading={creating}
        onCancel={() => {
          if (!creating) setCreateOpen(false)
        }}
        okText="创建"
        cancelText="取消"
        destroyOnHidden
      >
        {createErr && <Alert type="error" showIcon message={createErr} style={{ marginBottom: 12 }} />}
        <p className="kicker" style={{ marginTop: 0 }}>
          仅创建本地用户名/密码账号，不发送邮件。密码需由管理员当面或通过安全渠道转交。
        </p>
        <Form form={createForm} layout="vertical" requiredMark={false} preserve={false}>
          <Form.Item
            label="用户名"
            name="username"
            rules={[
              { required: true, whitespace: true, message: '请输入用户名' },
              { max: 64, message: '不能超过 64 个字符' },
            ]}
          >
            <Input autoComplete="off" placeholder="alice" />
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
          <Form.Item label="全局角色" name="role" initialValue="user">
            <Select
              options={[
                { value: 'user', label: '普通用户（可创建网络并成为所有者）' },
                { value: 'admin', label: '系统管理员（可管理所有用户与网络）' },
              ]}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={resetTarget ? `重置密码 · ${resetTarget.username}` : '重置密码'}
        open={resetTarget !== null}
        onOk={() => void resetPassword()}
        confirmLoading={resetting}
        onCancel={() => {
          if (!resetting) setResetTarget(null)
        }}
        okText="重置"
        cancelText="取消"
        destroyOnHidden
      >
        {resetErr && <Alert type="error" showIcon message={resetErr} style={{ marginBottom: 12 }} />}
        <p className="kicker" style={{ marginTop: 0 }}>
          设置新密码后，目标用户的其它登录会话将失效，下次登录需要修改密码。
        </p>
        <Form form={resetForm} layout="vertical" requiredMark={false} preserve={false}>
          <Form.Item
            label="新密码（至少 8 个字符）"
            name="password"
            rules={[
              { required: true, message: '请输入新密码' },
              { min: 8, message: '至少 8 个字符' },
              { max: 72, message: '不能超过 72 字节' },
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
