import { useCallback, useEffect, useState } from 'react'
import { Alert, Card, Table, Tag, Typography } from 'antd'
import { api } from '../api'
import type { Relay } from '../types'
import { relTime, shortId } from '../utils'

export default function Relays() {
  const [relays, setRelays] = useState<Relay[]>([])
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    try {
      const res = await api<{ relays: Relay[] }>('/v1/relays')
      setRelays(res.relays ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        中继
      </Typography.Title>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card
        size="small"
        title="中继节点"
        extra={<span className="kicker">来源 GET /v1/relays（登记即续期，超租约自动摘除）</span>}
      >
        <Table<Relay>
          rowKey="peer_id"
          size="small"
          pagination={false}
          dataSource={relays}
          locale={{ emptyText: <div className="kicker">暂无中继登记</div> }}
          columns={[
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
              title: '区域',
              dataIndex: 'region',
              render: (v: string) => v || <span className="kicker">—</span>,
            },
            {
              title: '地址',
              dataIndex: 'addrs',
              render: (v: string[] | null) =>
                v && v.length ? (
                  <>
                    {v.map((a) => (
                      <Tag key={a} className="mono">
                        {a}
                      </Tag>
                    ))}
                  </>
                ) : (
                  <span className="kicker">—</span>
                ),
            },
            { title: '最大预留', dataIndex: 'max_reservations' },
            {
              title: '最近登记',
              dataIndex: 'last_seen',
              render: (v: string) => <span className="kicker">{relTime(v)}</span>,
            },
          ]}
        />
      </Card>
    </>
  )
}
