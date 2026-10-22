import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Popconfirm, Table, message } from 'antd'
import { api, enc } from '../api'
import { canWriteNetwork } from '../auth-utils'
import AccessTag from '../components/AccessTag'
import CreateNetworkModal from '../components/CreateNetworkModal'
import PageHeader from '../components/PageHeader'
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
    <div className="page">
      <PageHeader
        eyebrow="Network fabric"
        title="组网"
        description="创建、查看与删除私有组网。任何已登录用户都可以创建组网并成为所有者。"
        actions={
          <Button type="primary" onClick={() => setCreateOpen(true)}>
            创建组网
          </Button>
        }
      />

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}

      <section className="panel">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">可访问的组网</h2>
            <p className="panel-note">只读成员只能查看网络资源；写操作需要 owner 或系统管理员。</p>
          </div>
        </div>
        <div className="panel-body panel-body--flush">
          <Table<Network>
            scroll={{ x: 760 }}
            rowKey="id"
            size="small"
            pagination={false}
            loading={loading}
            dataSource={networks}
            locale={{
              emptyText: (
                <div className="empty-state">
                  <strong>还没有组网</strong>
                  <span>创建第一个组网，再签发入网令牌，让网关接入这条私有通路。</span>
                  <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
                    创建组网
                  </Button>
                </div>
              ),
            }}
            columns={[
              {
                title: 'ID',
                dataIndex: 'id',
                render: (v: string) => <span className="mono">{v}</span>,
              },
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
              {
                title: '网关',
                dataIndex: 'nodes',
                render: (v: number) => <span className="mono">{v}</span>,
              },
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
        </div>
      </section>

      <CreateNetworkModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={() => void load()}
      />
    </div>
  )
}
