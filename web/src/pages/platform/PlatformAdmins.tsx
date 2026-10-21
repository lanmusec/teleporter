import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Input,
  Modal,
  Popconfirm,
  Segmented,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import { useAuth } from '../../auth'
import { usePlatform } from '../../platform'
import {
  adminGrantPayload,
  platformErrorMessage,
  type GrantMode,
} from '../../platform-api'
import type { PlatformAdmin } from '../../types'
import { fmtTime } from '../../utils'

export default function PlatformAdminsPage() {
  const { user, refresh } = useAuth()
  const { platformApi } = usePlatform()
  const [admins, setAdmins] = useState<PlatformAdmin[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const [grantOpen, setGrantOpen] = useState(false)
  const [mode, setMode] = useState<GrantMode>('username')
  const [value, setValue] = useState('')
  const [grantErr, setGrantErr] = useState('')
  const [grantBusy, setGrantBusy] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await platformApi<{ admins: PlatformAdmin[] }>('/v1/platform/admins')
      setAdmins(res.admins ?? [])
      setErr('')
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [platformApi])

  useEffect(() => {
    void load()
  }, [load])

  const openGrant = () => {
    setMode('username')
    setValue('')
    setGrantErr('')
    setGrantOpen(true)
  }

  const grant = async () => {
    let payload: { user_id?: number; username?: string }
    try {
      payload = adminGrantPayload(mode, value)
    } catch (e) {
      setGrantErr((e as Error).message)
      return
    }
    setGrantBusy(true)
    setGrantErr('')
    try {
      const res = await platformApi<{ admin: PlatformAdmin }>('/v1/platform/admins', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      message.success(`已授予「${res.admin?.username || value.trim()}」平台管理员权限`)
      setGrantOpen(false)
      void load()
    } catch (e) {
      setGrantErr(platformErrorMessage(e))
    } finally {
      setGrantBusy(false)
    }
  }

  const revoke = async (a: PlatformAdmin) => {
    try {
      await platformApi(`/v1/platform/admins/${a.user_id}`, { method: 'DELETE' })
      message.success(`已撤销「${a.username || `#${a.user_id}`}」的平台管理员权限`)
      if (a.user_id === user?.id) {
        // 撤销自身权限：刷新用户状态，由路由守卫送回控制台。
        try {
          await refresh()
        } catch {
          // ignore
        }
        return
      }
      void load()
    } catch (e) {
      setErr(platformErrorMessage(e))
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        平台管理员
      </Typography.Title>
      <Alert
        type="info"
        showIcon
        message="平台权限与团队角色完全独立"
        description="被授权的用户仍须自行启用 TOTP 才能使用平台接口。系统不允许撤销最后一个平台管理员；所有授权/撤销写入平台审计。"
        style={{ marginBottom: 16 }}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Card
        size="small"
        title="管理员列表"
        extra={
          <Space>
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
              刷新
            </Button>
            <Button size="small" type="primary" icon={<PlusOutlined />} onClick={openGrant}>
              授权
            </Button>
          </Space>
        }
      >
        <Table<PlatformAdmin>
          rowKey="user_id"
          size="small"
          loading={loading}
          pagination={false}
          dataSource={admins}
          locale={{ emptyText: <div className="kicker">暂无平台管理员</div> }}
          columns={[
            {
              title: '用户',
              dataIndex: 'username',
              render: (_: string, r) => (
                <div>
                  <div>
                    {r.username || '—'}
                    {r.user_id === user?.id && (
                      <Tag color="blue" style={{ marginLeft: 6 }}>
                        当前账号
                      </Tag>
                    )}
                  </div>
                  <div className="kicker mono">#{r.user_id}</div>
                </div>
              ),
            },
            {
              title: '邮箱',
              dataIndex: 'email',
              render: (v: string) => v || <span className="kicker">—</span>,
            },
            {
              title: '授权时间',
              dataIndex: 'created_at',
              render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
            },
            {
              title: '授权人',
              dataIndex: 'granted_by',
              render: (v: number) => (v ? <span className="mono">#{v}</span> : <span className="kicker">—</span>),
            },
            {
              title: '操作',
              key: 'ops',
              align: 'right',
              render: (_, r) => (
                <Popconfirm
                  title={`撤销「${r.username || `#${r.user_id}`}」的平台管理员权限？`}
                  description="撤销后该用户立即失去平台访问权限；不允许撤销最后一个平台管理员。"
                  okText="撤销"
                  cancelText="取消"
                  onConfirm={() => void revoke(r)}
                >
                  <Button type="link" size="small" danger>
                    撤销
                  </Button>
                </Popconfirm>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title="授权平台管理员"
        open={grantOpen}
        onOk={() => void grant()}
        confirmLoading={grantBusy}
        onCancel={() => {
          if (!grantBusy) setGrantOpen(false)
        }}
        okText="授权"
        cancelText="取消"
        destroyOnHidden
      >
        {grantErr && <Alert type="error" showIcon message={grantErr} style={{ marginBottom: 12 }} />}
        <Segmented
          block
          value={mode}
          options={[
            { label: '用户名 / 邮箱', value: 'username' },
            { label: '用户 ID', value: 'user_id' },
          ]}
          onChange={(v) => {
            setMode(v as GrantMode)
            setValue('')
            setGrantErr('')
          }}
        />
        <Input
          style={{ marginTop: 12 }}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={mode === 'username' ? '用户名或邮箱（精确匹配）' : '用户 ID（正整数）'}
          onPressEnter={() => void grant()}
          autoFocus
        />
        <div className="kicker" style={{ marginTop: 8 }}>
          授权后该用户须启用 TOTP 并完成二次验证才能使用平台接口。
        </div>
      </Modal>
    </>
  )
}
