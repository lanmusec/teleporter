import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Card, Popconfirm, Table, Tag, Tooltip, Typography, message } from 'antd'
import { api, enc } from '../api'
import { useAuth } from '../auth'
import { canOperate } from '../auth-utils'
import CreateNetworkModal from '../components/CreateNetworkModal'
import type { Network } from '../types'
import { fmtTime } from '../utils'

export default function Networks() {
  const { role } = useAuth()
  const writable = canOperate(role)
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
          writable ? (
            <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
              创建组网
            </Button>
          ) : undefined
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
              title: '虚拟段',
              dataIndex: 'vnet_placement',
              render: (v?: string) =>
                v ? (
                  <Tag className="mono">{v}</Tag>
                ) : (
                  <Tooltip title="未设置虚拟段放置（legacy）：不能与其他网络互联">
                    <Tag color="orange">legacy</Tag>
                  </Tooltip>
                ),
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
                  {writable && (
                    <Popconfirm
                      title={`删除组网 ${r.id}？（仅允许删除空网）`}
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
        组网之间默认隔离；同团队网络可发起互联请求，经主管理员批准后生效（双方均须已设置虚拟段放置）。
      </div>

      {writable && (
        <CreateNetworkModal open={createOpen} onClose={() => setCreateOpen(false)} onCreated={() => void load()} />
      )}
    </>
  )
}
