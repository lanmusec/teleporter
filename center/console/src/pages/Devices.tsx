import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Popconfirm, Table, Tag, Typography, message } from 'antd'
import { api } from '../api'
import PageHeader from '../components/PageHeader'
import type { ClientDevice } from '../types'
import { relTime, shortId } from '../utils'

export default function Devices() {
  const [devices, setDevices] = useState<ClientDevice[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ devices: ClientDevice[] }>('/v1/devices')
      setDevices(res.devices ?? [])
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

  const revoke = async (d: ClientDevice) => {
    try {
      const res = await api<{ epoch: number }>(`/v1/devices/${d.id}`, { method: 'DELETE' })
      message.success(`已吊销设备 #${d.id}（撤销 epoch ${res.epoch}）`)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Devices / per-user"
        title="设备"
        description="PC 客户端首次用账号密码绑定后，以设备密钥续签。吊销后网关拒绝该设备的新代理连接；重新绑定需管理员处理。"
        actions={
          <Button size="small" onClick={() => void load()} loading={loading}>
            刷新
          </Button>
        }
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Table<ClientDevice>
        scroll={{ x: 900 }}
        rowKey="id"
        size="small"
        loading={loading}
        pagination={false}
        dataSource={devices}
        locale={{ emptyText: <div className="kicker">暂无已绑定设备</div> }}
        columns={[
          { title: '#', dataIndex: 'id', width: 70, render: (v: number) => <span className="mono">{v}</span> },
          {
            title: '设备',
            key: 'device',
            render: (_, d) => (
              <>
                <div>{d.name || <span className="kicker">未命名</span>}</div>
                <span className="kicker">{d.platform || '—'}</span>
              </>
            ),
          },
          {
            title: '用户',
            dataIndex: 'username',
            render: (v: string | undefined, d) => v || `用户 #${d.user_id}`,
          },
          {
            title: 'PeerID',
            dataIndex: 'peer_id',
            render: (v: string) => (
              <Typography.Text className="mono" copyable={{ text: v, tooltips: ['复制', '已复制'] }}>
                {shortId(v, 18)}
              </Typography.Text>
            ),
          },
          {
            title: '状态',
            dataIndex: 'status',
            width: 100,
            render: (v: string) =>
              v === 'active' ? <Tag color="green">已绑定</Tag> : <Tag color="red">已吊销</Tag>,
          },
          {
            title: '最近在线 / 绑定时间',
            key: 'seen',
            render: (_, d) => (
              <span className="kicker">
                {relTime(d.last_seen_at)} · {relTime(d.created_at)}
              </span>
            ),
          },
          {
            title: '',
            key: 'ops',
            align: 'right',
            width: 100,
            render: (_, d) =>
              d.status === 'active' ? (
                <Popconfirm
                  title={`吊销设备 ${d.name || `#${d.id}`}？（网关将拒绝该设备的新连接）`}
                  okText="吊销"
                  cancelText="取消"
                  onConfirm={() => void revoke(d)}
                >
                  <Button type="link" size="small" danger>
                    吊销
                  </Button>
                </Popconfirm>
              ) : (
                <span className="kicker">—</span>
              ),
          },
        ]}
      />
    </>
  )
}
