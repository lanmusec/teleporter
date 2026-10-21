import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Popconfirm, Table, Tag, Typography, message } from 'antd'
import { api } from '../api'
import { useAuth } from '../auth'
import { canOperate } from '../auth-utils'
import EnrollCommandModal from '../components/EnrollCommandModal'
import type { Token } from '../types'
import { fmtTime, relTime, shortId } from '../utils'

export default function Tokens() {
  const { role } = useAuth()
  const writable = canOperate(role)
  const [tokens, setTokens] = useState<Token[]>([])
  const [err, setErr] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const toks = await api<{ tokens: Token[] }>('/v1/tokens')
      setTokens(toks.tokens ?? [])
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
    setCreateOpen(true)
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
          writable ? (
            <Button type="primary" size="small" onClick={openCreate}>
              生成令牌
            </Button>
          ) : undefined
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
            {
              title: '组网',
              dataIndex: 'network',
              render: (_: string | undefined, r: Token) =>
                r.network ? (
                  <Tag className="mono">{r.network}</Tag>
                ) : r.network_uid ? (
                  <span className="kicker">#{r.network_uid}</span>
                ) : (
                  <span className="kicker">—</span>
                ),
            },
            {
              title: '创建者',
              dataIndex: 'created_by_username',
              render: (_: string | undefined, r: Token) =>
                r.created_by_username ? (
                  <span>{r.created_by_username}</span>
                ) : r.created_by ? (
                  <span className="kicker">用户 #{r.created_by}</span>
                ) : (
                  <span className="kicker">—</span>
                ),
            },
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
              render: (_, r) =>
                writable ? (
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
                ) : null,
            },
          ]}
        />
      </Card>
      <div className="kicker" style={{ marginTop: 12 }}>
        网关首启配置 <code>enroll_token: "tp-enr-…"</code> 即可入网；明文仅生成时显示一次，丢失请吊销后重发。
      </div>

      {writable && (
        <EnrollCommandModal
          open={createOpen}
          onClose={() => setCreateOpen(false)}
          onCreated={() => void load()}
        />
      )}
    </>
  )
}
