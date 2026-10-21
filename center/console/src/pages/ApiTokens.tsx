import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import { PlusOutlined } from '@ant-design/icons'
import { api } from '../api'
import { useAuth } from '../auth'
import { apiErrorCode, MAX_API_TOKENS } from '../auth-utils'
import type { APIToken } from '../types'
import { fmtTime, relTime } from '../utils'

interface CreateFields {
  name: string
}

interface CreatedToken {
  name: string
  plaintext: string
}

export default function ApiTokens() {
  const { activeTeam, methods } = useAuth()
  const saas = methods?.deployment_mode === 'saas'
  const [tokens, setTokens] = useState<APIToken[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)
  const [createBusy, setCreateBusy] = useState(false)
  const [createErr, setCreateErr] = useState('')
  const [created, setCreated] = useState<CreatedToken | null>(null)
  const [form] = Form.useForm<CreateFields>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ tokens?: APIToken[] }>('/v1/auth/api-tokens')
      setTokens(res.tokens ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  // 上限仅 saas 生效；private 不限制数量，由后端错误兜底。
  const capReached = saas && tokens.length >= MAX_API_TOKENS

  const openCreate = () => {
    form.resetFields()
    setCreateErr('')
    setCreateOpen(true)
  }

  const create = async () => {
    const v = await form.validateFields()
    setCreateBusy(true)
    setCreateErr('')
    try {
      const res = await api<{ token: APIToken; plaintext: string }>('/v1/auth/api-tokens', {
        method: 'POST',
        body: JSON.stringify({ name: v.name.trim() }),
      })
      setCreateOpen(false)
      setCreated({ name: res.token?.name || v.name.trim(), plaintext: res.plaintext })
      message.success('API Token 已创建')
      void load()
    } catch (e) {
      if (saas && apiErrorCode(e) === 'limit_exceeded') {
        setCreateErr(`已达上限：每位用户在每个团队最多 ${MAX_API_TOKENS} 个 API Token`)
      } else {
        setCreateErr((e as Error).message)
      }
    } finally {
      setCreateBusy(false)
    }
  }

  const revoke = async (t: APIToken) => {
    try {
      await api(`/v1/auth/api-tokens/${encodeURIComponent(String(t.id))}`, { method: 'DELETE' })
      message.success('API Token 已删除，使用该令牌的请求将立即失效')
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        API Token
      </Typography.Title>
      <Alert
        type="info"
        showIcon
        message={`机器凭据 · 当前团队：${activeTeam?.name ?? '—'}`}
        description={
          <>
            用于 CLI/自动化访问业务资源 API（网络、节点、路由、ACL、enroll token、中继只读等）。请求头使用{' '}
            <code>Authorization: Bearer ol-api-…</code>；同时携带 Cookie 时以 Bearer 为准。
            <br />
            API Token <b>不能</b>访问账户、团队/邀请/审计、用户管理与 TOTP 接口；其角色按当前团队成员关系实时解析，
            成员被移出团队或令牌被删除后立即失效。{saas ? `每人每团队最多 ${MAX_API_TOKENS} 个。` : '私有部署不限制令牌数量。'}
          </>
        }
        style={{ marginBottom: 16 }}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card
        size="small"
        title="我的 API Token"
        extra={
          <Tooltip title={capReached ? `已达上限（${MAX_API_TOKENS} 个）` : undefined}>
            <span>
              <Button type="primary" size="small" icon={<PlusOutlined />} disabled={capReached} onClick={openCreate}>
                创建 Token
              </Button>
            </span>
          </Tooltip>
        }
      >
        <Table<APIToken>
          rowKey={(r) => String(r.id)}
          size="small"
          pagination={false}
          loading={loading}
          dataSource={tokens}
          locale={{ emptyText: <div className="kicker">暂无 API Token</div> }}
          columns={[
            {
              title: '名称',
              dataIndex: 'name',
              render: (v: string) => v || <span className="kicker">—</span>,
            },
            {
              title: '创建时间',
              dataIndex: 'created_at',
              render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
            },
            {
              title: '最近使用',
              dataIndex: 'last_used_at',
              render: (v?: string) => (v ? <span className="kicker">{relTime(v)}</span> : <span className="kicker">从未使用</span>),
            },
            {
              title: '有效期',
              dataIndex: 'expires_at',
              render: (v?: string) =>
                v ? <span className="kicker">{fmtTime(v)}</span> : <Tag color="green">不过期</Tag>,
            },
            {
              title: '',
              key: 'ops',
              align: 'right',
              render: (_, r) => (
                <Popconfirm
                  title={`删除 API Token「${r.name}」？使用该令牌的程序将立即失去访问权限`}
                  okText="删除"
                  cancelText="取消"
                  onConfirm={() => void revoke(r)}
                >
                  <Button type="link" size="small" danger>
                    删除
                  </Button>
                </Popconfirm>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        title="创建 API Token"
        open={createOpen}
        onOk={() => void create()}
        confirmLoading={createBusy}
        onCancel={() => setCreateOpen(false)}
        okText="创建"
        cancelText="取消"
        destroyOnHidden
      >
        <p className="kicker" style={{ marginTop: 0 }}>
          令牌在创建后仅显示一次，作用范围为当前团队（{activeTeam?.name ?? '—'}）。
        </p>
        {createErr && <Alert type="error" showIcon message={createErr} style={{ marginBottom: 12 }} />}
        <Form form={form} layout="vertical" requiredMark={false} preserve={false}>
          <Form.Item
            label="名称"
            name="name"
            rules={[
              { required: true, whitespace: true, message: '请输入名称' },
              { max: 64, message: '不能超过 64 个字符' },
            ]}
          >
            <Input placeholder="例如：ci-deploy" maxLength={64} autoComplete="off" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="API Token 已创建"
        open={created !== null}
        onCancel={() => setCreated(null)}
        footer={<Button onClick={() => setCreated(null)}>我已保存</Button>}
        width={560}
      >
        <Alert
          type="warning"
          showIcon
          message="明文 Token 仅显示这一次"
          description="关闭后无法再次查看；如遗失请删除后重新创建。请勿提交到代码仓库或日志。"
          style={{ marginBottom: 12 }}
        />
        {created && (
          <>
            <div className="kicker" style={{ marginBottom: 4 }}>
              {created.name}
            </div>
            <Typography.Paragraph
              className="mono"
              copyable={{ text: created.plaintext }}
              style={{ marginBottom: 8, wordBreak: 'break-all' }}
            >
              {created.plaintext}
            </Typography.Paragraph>
            <Space direction="vertical" size={2} className="kicker">
              <span>
                示例：<code>curl -H "Authorization: Bearer {created.plaintext}" https://…/v1/networks</code>
              </span>
              <span>该令牌不能调用 /v1/auth/**、/v1/teams/**、/v1/users/** 等账户与管理面接口。</span>
            </Space>
          </>
        )}
      </Modal>
    </>
  )
}
