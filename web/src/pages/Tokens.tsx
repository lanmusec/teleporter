import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { CopyOutlined } from '@ant-design/icons'
import { api } from '../api'
import type { Network, Token } from '../types'
import { fmtTime, relTime, shortId } from '../utils'

const TTL_OPTIONS = [
  { value: 3600, label: '1 小时' },
  { value: 86400, label: '24 小时' },
  { value: 604800, label: '7 天' },
]

interface CreateResp {
  token: Token
  plaintext: string
}

export default function Tokens() {
  const [tokens, setTokens] = useState<Token[]>([])
  const [networks, setNetworks] = useState<Network[]>([])
  const [err, setErr] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [plaintext, setPlaintext] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [form] = Form.useForm<{ network: string; ttl_sec: number; uses: number }>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [toks, nets] = await Promise.all([
        api<{ tokens: Token[] }>('/v1/tokens'),
        api<{ networks: Network[] }>('/v1/networks'),
      ])
      setTokens(toks.tokens ?? [])
      setNetworks(nets.networks ?? [])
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

  const openCreate = () => {
    form.resetFields()
    setPlaintext(null)
    setCreateOpen(true)
  }

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    try {
      const res = await api<CreateResp>('/v1/tokens', {
        method: 'POST',
        body: JSON.stringify(v),
      })
      setPlaintext(res.plaintext)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const revoke = async (id: string) => {
    try {
      await api(`/v1/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' })
      message.success('已吊销令牌')
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        令牌
      </Typography.Title>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card
        size="small"
        title="接入令牌"
        extra={
          <Button type="primary" size="small" onClick={openCreate}>
            生成令牌
          </Button>
        }
      >
        <Table<Token>
          rowKey="id"
          size="small"
          pagination={false}
          loading={loading}
          dataSource={tokens}
          locale={{ emptyText: <div className="kicker">暂无令牌——生成后交网关现场配置 enroll_token</div> }}
          columns={[
            {
              title: 'ID',
              dataIndex: 'id',
              render: (v: string) => (
                <Typography.Text className="mono" copyable={{ text: v, tooltips: ['复制', '已复制'] }}>
                  {shortId(v, 12)}
                </Typography.Text>
              ),
            },
            { title: '组网', dataIndex: 'network', render: (v: string) => <Tag className="mono">{v}</Tag> },
            {
              title: '剩余次数',
              dataIndex: 'uses_left',
              render: (v: number) => (v > 0 ? v : <Tag color="red">已用尽</Tag>),
            },
            {
              title: '使用记录',
              dataIndex: 'used_by',
              render: (v: string[] | null) =>
                v && v.length ? (
                  <Typography.Text className="mono" ellipsis={{ tooltip: v.join('\n') }} style={{ maxWidth: 220 }}>
                    {v.length} 个 PeerID：{shortId(v[0], 14)}
                    {v.length > 1 ? ` 等` : ''}
                  </Typography.Text>
                ) : (
                  <span className="kicker">未使用</span>
                ),
            },
            {
              title: '有效期至',
              dataIndex: 'expires_at',
              render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
            },
            {
              title: '创建',
              dataIndex: 'created_at',
              render: (v: string) => <span className="kicker">{relTime(v)}</span>,
            },
            {
              title: '',
              key: 'ops',
              align: 'right',
              render: (_, r) => (
                <Popconfirm
                  title={`吊销令牌 ${shortId(r.id, 12)}？（已入网节点不受影响）`}
                  okText="吊销"
                  cancelText="取消"
                  onConfirm={() => void revoke(r.id)}
                >
                  <Button type="link" size="small" danger>
                    吊销
                  </Button>
                </Popconfirm>
              ),
            },
          ]}
        />
      </Card>
      <div className="kicker" style={{ marginTop: 12 }}>
        网关首启配置 <code>enroll_token: "ol-enr-…"</code> 即可入网；明文仅生成时显示一次，丢失请吊销后重发。
      </div>

      <Modal
        title={plaintext ? '令牌已生成（明文仅显示一次）' : '生成接入令牌'}
        open={createOpen}
        onOk={() => (plaintext ? setCreateOpen(false) : void submit())}
        confirmLoading={busy}
        onCancel={() => setCreateOpen(false)}
        okText={plaintext ? '我已保存' : '生成'}
        cancelText={plaintext ? '关闭' : '取消'}
        cancelButtonProps={plaintext ? { style: { display: 'none' } } : undefined}
      >
        {plaintext ? (
          <>
            <Alert
              type="warning"
              showIcon
              message="请立即复制保存——关闭后将无法再次查看明文"
              style={{ marginBottom: 12 }}
            />
            <Row gutter={8}>
              <Col flex="auto">
                <Input readOnly value={plaintext} className="mono" onFocus={(e) => e.target.select()} />
              </Col>
              <Col>
                <Button
                  icon={<CopyOutlined />}
                  onClick={() => {
                    void navigator.clipboard.writeText(plaintext).then(() => message.success('已复制'))
                  }}
                >
                  复制
                </Button>
              </Col>
            </Row>
          </>
        ) : (
          <Form form={form} layout="vertical" requiredMark={false} initialValues={{ ttl_sec: 86400, uses: 1 }}>
            <Form.Item label="组网" name="network" rules={[{ required: true, message: '请选择组网' }]}>
              <Select
                placeholder="选择入网归属"
                options={networks.map((n) => ({ value: n.id, label: `${n.id}（${n.name || '未命名'}）` }))}
              />
            </Form.Item>
            <Row gutter={12}>
              <Col span={12}>
                <Form.Item label="有效期" name="ttl_sec">
                  <Select options={TTL_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item label="可用次数（批量部署可共用）" name="uses">
                  <InputNumber min={1} max={100000} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
            </Row>
          </Form>
        )}
      </Modal>
    </>
  )
}
