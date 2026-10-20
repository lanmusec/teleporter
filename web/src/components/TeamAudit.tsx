import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Space, Table, Tag } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { api } from '../api'
import type { AuditEvent } from '../types'
import { fmtTime } from '../utils'

const PAGE_SIZE = 100

interface Props {
  teamId: number
}

function detailText(detail: unknown): string {
  if (detail === null || detail === undefined) return ''
  if (typeof detail === 'string') return detail
  try {
    return JSON.stringify(detail, null, 2)
  } catch {
    return String(detail)
  }
}

function mergeEvents(prev: AuditEvent[], next: AuditEvent[]): AuditEvent[] {
  const seen = new Set(prev.map((e) => String(e.id)))
  const merged = [...prev]
  for (const e of next) {
    const key = String(e.id)
    if (seen.has(key)) continue
    seen.add(key)
    merged.push(e)
  }
  return merged
}

export default function TeamAudit({ teamId }: Props) {
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [moreBusy, setMoreBusy] = useState(false)
  const [hasMore, setHasMore] = useState(false)

  const fetchPage = useCallback(
    async (beforeId?: AuditEvent['id']) => {
      const query = new URLSearchParams({ limit: String(PAGE_SIZE) })
      if (beforeId !== undefined && beforeId !== null) query.set('before_id', String(beforeId))
      return api<{ events?: AuditEvent[] }>(`/v1/teams/${teamId}/audit?${query.toString()}`)
    },
    [teamId],
  )

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await fetchPage()
      const list = res.events ?? []
      setEvents(list)
      setHasMore(list.length === PAGE_SIZE)
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [fetchPage])

  useEffect(() => {
    void load()
  }, [load])

  const loadMore = async () => {
    const last = events[events.length - 1]
    if (!last) return
    setMoreBusy(true)
    try {
      const res = await fetchPage(last.id)
      const list = res.events ?? []
      setEvents((prev) => mergeEvents(prev, list))
      setHasMore(list.length === PAGE_SIZE)
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setMoreBusy(false)
    }
  }

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12 }}>
        <div className="kicker" style={{ flex: 1 }}>
          团队审计为 append-only；仅主管理员/管理员可查看（API Token 不可读取）。含操作者、动作、目标与来源 IP。
        </div>
        <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
          刷新
        </Button>
      </div>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Table<AuditEvent>
        rowKey={(r) => String(r.id)}
        size="small"
        pagination={false}
        loading={loading}
        dataSource={events}
        locale={{ emptyText: <div className="kicker">暂无审计记录</div> }}
        expandable={{
          rowExpandable: (r) => Boolean(detailText(r.detail)),
          expandedRowRender: (r) => (
            <pre className="mono" style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
              {detailText(r.detail)}
            </pre>
          ),
        }}
        columns={[
          {
            title: '时间',
            dataIndex: 'at',
            width: 150,
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: '操作者',
            dataIndex: 'actor',
            width: 180,
            render: (_: string, r) => (
              <Space size={4} wrap>
                <span>{r.actor || (r.actor_user_id ? `用户 #${r.actor_user_id}` : '系统')}</span>
                {(r.roles ?? []).map((x) => (
                  <Tag key={x}>{x}</Tag>
                ))}
              </Space>
            ),
          },
          { title: '动作', dataIndex: 'action', width: 170 },
          {
            title: '目标',
            dataIndex: 'target',
            ellipsis: true,
            render: (v: string) => (v ? <span className="mono">{v}</span> : <span className="kicker">—</span>),
          },
          {
            title: '方法',
            dataIndex: 'method',
            width: 90,
            render: (v: string) => (v ? <Tag className="mono">{v}</Tag> : <span className="kicker">—</span>),
          },
          {
            title: 'IP',
            dataIndex: 'ip',
            width: 140,
            render: (v?: string) => (v ? <span className="mono">{v}</span> : <span className="kicker">—</span>),
          },
        ]}
      />
      {hasMore && (
        <div style={{ marginTop: 12, textAlign: 'center' }}>
          <Button size="small" loading={moreBusy} onClick={() => void loadMore()}>
            加载更早的审计记录
          </Button>
        </div>
      )}
    </>
  )
}
