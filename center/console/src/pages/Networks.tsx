import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Card, Popconfirm, Table, Typography, message } from 'antd'
import { api, enc } from '../api'
import { canWriteNetwork } from '../auth-utils'
import AccessTag from '../components/AccessTag'
import CreateNetworkModal from '../components/CreateNetworkModal'
import type { Network } from '../types'
import { fmtTime } from '../utils'

function ownerText(n: Network): string {
  if (n.owner_username) return n.owner_username
  if (n.owner_user_id) return `#${n.owner_user_id}`
  return '—'
}

export default function Networks() {
  const [networks, setNetworks] = useState<Network[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [createOpen, setCreateOpen] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ networks: Network[] }>('/v1/networks')
      setNetworks(res.networks ?? [])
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

  const del = async (id: string) => {
    try {
      await api(`/v1/networks/${enc(id)}`, { method: 'DELETE' })
      message.success(`已删除组网 ${id}`)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        组网
      </Typography.Title>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}

      <Card
        size="small"
        title="组网列表"
        extra={
          <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
            创建组网
          </Button>
        }
      >
        <Table<Network>
          rowKey="id"
          size="small"
          pagination={false}
          loading={loading}
          dataSource={networks}
          columns={[
            { title: 'ID', dataIndex: 'id', render: (v: string) => <span className="mono">{v}</span> },
            { title: '名称', dataIndex: 'name' },
            {
              title: '所有者',
              key: 'owner',
              render: (_, r) => <span className="kicker">{ownerText(r)}</span>,
            },
            {
              title: '我的权限',
              key: 'access',
              render: (_, r) => <AccessTag access={r.access} />,
            },
            { title: '网关数', dataIndex: 'nodes' },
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
                <>
                  <Link to={`/networks/${enc(r.id)}`}>查看</Link>
                  {canWriteNetwork(r) && (
                    <Popconfirm
                      title={`删除组网 ${r.id}？`}
                      description="删除后不可恢复。"
                      okText="删除"
                      cancelText="取消"
                      onConfirm={() => void del(r.id)}
                    >
                      <Button type="link" size="small" danger style={{ marginLeft: 8 }}>
                        删除
                      </Button>
                    </Popconfirm>
                  )}
                </>
              ),
            },
          ]}
        />
      </Card>

      <div className="kicker" style={{ marginTop: 12 }}>
        任何已登录用户均可创建组网并成为所有者；所有者可添加只读成员，成员只能查看网络资源。
      </div>

      <CreateNetworkModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={() => void load()}
      />
    </>
  )
}
