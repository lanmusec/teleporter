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
  message,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { useAuth } from '../auth'
import { apiErrorCode, roleKey } from '../auth-utils'
import PageHeader from '../components/PageHeader'
import { translate } from '../i18n'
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

const USER_ERROR_KEYS: Record<string, string> = {
  last_admin: 'users.errors.lastAdmin',
  last_admin_required: 'users.errors.lastAdmin',
  last_system_admin: 'users.errors.lastAdmin',
  cannot_disable_last_admin: 'users.errors.lastAdmin',
  cannot_demote_last_admin: 'users.errors.lastAdmin',
  self_disable: 'users.errors.selfDisable',
  cannot_disable_self: 'users.errors.selfDisable',
  self_protected: 'users.errors.selfDisable',
  username_taken: 'users.errors.usernameTaken',
  user_exists: 'users.errors.usernameTaken',
  user_not_found: 'users.errors.userNotFound',
  not_found: 'users.errors.userNotFound',
  invalid_role: 'users.errors.invalidRole',
  invalid_password: 'users.errors.invalidPassword',
  forbidden: 'users.errors.forbidden',
}

function userErrorMessage(err: unknown): string {
  const code = apiErrorCode(err)
  const mapped = USER_ERROR_KEYS[code]
  if (mapped) return translate(mapped)
  // Backend code names for last-admin cases may vary slightly; fall back to semantic matching.
  if (code.includes('last') && code.includes('admin')) {
    return translate('users.errors.lastAdmin')
  }
  if (code.includes('self') && (code.includes('disable') || code.includes('demote'))) {
    return translate('users.errors.selfDisableOrDemote')
  }
  return (err as Error)?.message || translate('users.errors.operationFailed')
}

function lastLoginText(v?: string | null): string {
  if (!v || v.startsWith('0001-01-01')) return translate('users.neverLoggedIn')
  return relTime(v)
}

export default function Users() {
  const { t } = useTranslation()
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
      message.success(t('users.created', { username: v.username.trim() }))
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
        resetTarget.id === user?.id
          ? t('users.resetDoneSelf', { username: resetTarget.username })
          : t('users.resetDoneOther', { username: resetTarget.username }),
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
      message.success(
        disabled
          ? t('users.disabledDone', { username: u.username })
          : t('users.enabledDone', { username: u.username }),
      )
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
      message.success(
        t('users.roleChanged', {
          username: u.username,
          role: translate(roleKey(role)),
        }),
      )
      void load()
      if (u.id === user?.id) void refresh()
    } catch (e) {
      message.error(userErrorMessage(e))
      void load()
    }
  }

  return (
    <>
      <PageHeader
        eyebrow={t('eyebrow.users')}
        title={t('users.title')}
        description={t('users.description')}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card
        size="small"
        title={t('users.cardTitle')}
        extra={
          <Space>
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
              {t('common.refresh')}
            </Button>
            <Button type="primary" size="small" icon={<PlusOutlined />} onClick={openCreate}>
              {t('users.create')}
            </Button>
          </Space>
        }
      >
        <Table<AdminUser>
          scroll={{ x: 760 }}
          rowKey="id"
          size="small"
          loading={loading}
          dataSource={users}
          pagination={{ pageSize: 20, hideOnSinglePage: true }}
          locale={{ emptyText: <div className="kicker">{t('users.empty')}</div> }}
          columns={[
            {
              title: t('users.user'),
              dataIndex: 'username',
              render: (_: string, r) => (
                <Space size={6}>
                  <Link to={`/users/${r.id}`}>{r.username}</Link>
                  <span className="kicker mono">#{r.id}</span>
                  {r.id === user?.id && <Tag>{t('users.current')}</Tag>}
                </Space>
              ),
            },
            {
              title: t('users.role'),
              dataIndex: 'role',
              width: 150,
              render: (v: UserRole, r) => (
                <Select<UserRole>
                  size="small"
                  value={v}
                  style={{ width: 130 }}
                  options={[
                    { value: 'admin', label: t('users.roleAdmin') },
                    { value: 'user', label: t('users.roleUser') },
                  ]}
                  onChange={(role) => void setRole(r, role)}
                />
              ),
            },
            {
              title: t('users.status'),
              key: 'status',
              render: (_, r) => (
                <Space size={4} wrap>
                  {r.disabled ? <Tag color="red">{t('users.disabledTag')}</Tag> : <Tag color="green">{t('users.activeTag')}</Tag>}
                  {r.must_change_password && <Tag color="orange">{t('users.mustChangeTag')}</Tag>}
                </Space>
              ),
            },
            {
              title: t('users.createdAt'),
              dataIndex: 'created_at',
              render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
            },
            {
              title: t('users.lastLogin'),
              dataIndex: 'last_login_at',
              render: (v?: string | null) => <span className="kicker">{lastLoginText(v)}</span>,
            },
            {
              title: t('users.actions'),
              key: 'ops',
              align: 'right',
              render: (_, r) => (
                <Space size={0} wrap>
                  <Button type="link" size="small" onClick={() => openReset(r)}>
                    {t('users.resetPassword')}
                  </Button>
                  {r.id === user?.id ? (
                    <Tooltip title={t('users.cannotDisableSelf')}>
                      <Button type="link" size="small" disabled>
                        {t('common.disableAction')}
                      </Button>
                    </Tooltip>
                  ) : (
                    <Popconfirm
                      title={
                        r.disabled
                          ? t('users.enableConfirm', { username: r.username })
                          : t('users.disableConfirm', { username: r.username })
                      }
                      okText={r.disabled ? t('common.enableAction') : t('common.disableAction')}
                      cancelText={t('common.cancel')}
                      okButtonProps={{ danger: !r.disabled }}
                      onConfirm={() => void setDisabled(r, !r.disabled)}
                    >
                      <Button type="link" size="small" danger={!r.disabled}>
                        {r.disabled ? t('common.enableAction') : t('common.disableAction')}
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
        title={t('users.createTitle')}
        open={createOpen}
        onOk={() => void createUser()}
        confirmLoading={creating}
        onCancel={() => {
          if (!creating) setCreateOpen(false)
        }}
        okText={t('common.create')}
        cancelText={t('common.cancel')}
        destroyOnHidden
      >
        {createErr && <Alert type="error" showIcon message={createErr} style={{ marginBottom: 12 }} />}
        <p className="kicker" style={{ marginTop: 0 }}>
          {t('users.createNote')}
        </p>
        <Form form={createForm} layout="vertical" requiredMark={false} preserve={false}>
          <Form.Item
            label={t('common.username')}
            name="username"
            rules={[
              { required: true, whitespace: true, message: t('users.usernameRequired') },
              { max: 64, message: t('users.usernameMax') },
            ]}
          >
            <Input autoComplete="off" placeholder="alice" />
          </Form.Item>
          <Form.Item
            label={t('users.initialPassword')}
            name="password"
            rules={[
              { required: true, message: t('users.initialPasswordRequired') },
              { min: 8, message: t('users.passwordMin') },
              { max: 72, message: t('users.passwordMax') },
            ]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item label={t('users.globalRole')} name="role" initialValue="user">
            <Select
              options={[
                { value: 'user', label: t('users.roleUserOption') },
                { value: 'admin', label: t('users.roleAdminOption') },
              ]}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={
          resetTarget ? t('users.resetTitleWithUser', { username: resetTarget.username }) : t('users.resetTitle')
        }
        open={resetTarget !== null}
        onOk={() => void resetPassword()}
        confirmLoading={resetting}
        onCancel={() => {
          if (!resetting) setResetTarget(null)
        }}
        okText={t('users.resetAction')}
        cancelText={t('common.cancel')}
        destroyOnHidden
      >
        {resetErr && <Alert type="error" showIcon message={resetErr} style={{ marginBottom: 12 }} />}
        <p className="kicker" style={{ marginTop: 0 }}>
          {t('users.resetNote')}
        </p>
        <Form form={resetForm} layout="vertical" requiredMark={false} preserve={false}>
          <Form.Item
            label={t('users.newPassword')}
            name="password"
            rules={[
              { required: true, message: t('users.newPasswordRequired') },
              { min: 8, message: t('users.passwordMin') },
              { max: 72, message: t('users.passwordMax') },
            ]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item
            label={t('users.confirmPassword')}
            name="confirm"
            dependencies={['password']}
            rules={[
              { required: true, message: t('users.confirmRequired') },
              ({ getFieldValue }) => ({
                validator(_, value) {
                  if (!value || getFieldValue('password') === value) return Promise.resolve()
                  return Promise.reject(new Error(t('users.mismatch')))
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
