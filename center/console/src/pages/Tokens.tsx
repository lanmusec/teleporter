import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Popconfirm, Table, Tag, Typography, message } from 'antd'
import { api } from '../api'
import { useAuth } from '../auth'
import { canWriteNetwork, isSystemAdmin } from '../auth-utils'
import EnrollCommandModal from '../components/EnrollCommandModal'
import PageHeader from '../components/PageHeader'
import type { Network, Token } from '../types'
import { fmtTime, relTime, shortId } from '../utils'

export default function Tokens() {
  const { user } = useAuth()
  const [tokens, setTokens] = useState<Token[]>([])
  const [networks, setNetworks] = useState<Network[]>([])
  const [err, setErr] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [loading, setLoading] = useState(true)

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

  const writableNetworks = networks.filter(canWriteNetwork)
  const canCreate = writableNetworks.length > 0

  // 令牌只可按所属网络权限吊销；无法解析归属时仅系统管理员可尝试。
  const canRevoke = (r: Token): boolean => {
    if (!r.network) return isSystemAdmin(user)
    const net = networks.find((n) => n.id === r.network)
    return net ? canWriteNetwork(net) : isSystemAdmin(user)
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
      <PageHeader
        eyebrow="Enrollment / access"
        title="令牌"
        description="为组网签发一次性或多次使用的入网令牌。明文只显示一次。"
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      {!loading && !canCreate && (
        <Alert
          type="info"
          showIcon
          message="只读访问：你可以查看令牌列表，但不能创建或吊销令牌。"
          description="创建/吊销令牌需要是网络所有者或系统管理员。"
          style={{ marginBottom: 16 }}
        />
      )}
      <Card
        size="small"
        title="接入令牌"
        extra={
          canCreate ? (
            <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
              生成令牌
            </Button>
          ) : undefined
        }
      >
        <Table<Token>
          scroll={{ x: 760 }}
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
                canRevoke(r) ? (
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
        成员可查看其可见网络的令牌，创建与吊销仅限所有者/系统管理员。
      </div>

      {canCreate && (
        <EnrollCommandModal
          open={createOpen}
          onClose={() => setCreateOpen(false)}
          onCreated={() => void load()}
        />
      )}
    </>
  )
}
