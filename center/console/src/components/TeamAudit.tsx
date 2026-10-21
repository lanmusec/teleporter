import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, DatePicker, Space, Table, Tag, message } from 'antd'
import { DownloadOutlined, ReloadOutlined } from '@ant-design/icons'
import { api } from '../api'
import { useAuth } from '../auth'
import { canAdmin } from '../auth-utils'
import {
  AUDIT_EXPORT_TRUNCATED_WARNING,
  auditExportErrorMessage,
  downloadAuditExport,
  type AuditExportFormat,
} from '../audit-export'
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
  const { role } = useAuth()
  const canExport = canAdmin(role)
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [moreBusy, setMoreBusy] = useState(false)
  const [hasMore, setHasMore] = useState(false)
  const [exporting, setExporting] = useState<AuditExportFormat | null>(null)
  const [exportRange, setExportRange] = useState<[string, string] | null>(null)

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

  const exportAudit = async (format: AuditExportFormat) => {
    setExporting(format)
    setErr('')
    try {
      const result = await downloadAuditExport({
        path: `/v1/teams/${teamId}/audit/export`,
        format,
        params: {
          from: exportRange?.[0] || undefined,
          to: exportRange?.[1] || undefined,
        },
        fallbackFilename: `teleporter-audit-team-${teamId}.${format}`,
      })
      if (result.truncated) {
        message.warning({
          content: AUDIT_EXPORT_TRUNCATED_WARNING,
          key: 'audit-export-truncated',
        })
      }
    } catch (e) {
      setErr(auditExportErrorMessage(e))
    } finally {
      setExporting(null)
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
      {canExport && (
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            gap: 8,
            marginBottom: 12,
          }}
        >
          <span className="kicker">导出时间范围（可选，按事件时间）：</span>
          <DatePicker.RangePicker
            size="small"
            format="YYYY-MM-DD"
            allowClear
            placeholder={['开始日期', '结束日期']}
            onChange={(_, dates) =>
              setExportRange(dates[0] || dates[1] ? [dates[0], dates[1]] : null)
            }
          />
          <Button
            size="small"
            icon={<DownloadOutlined />}
            loading={exporting === 'jsonl'}
            disabled={exporting !== null && exporting !== 'jsonl'}
            onClick={() => void exportAudit('jsonl')}
          >
            导出 JSONL
          </Button>
          <Button
            size="small"
            icon={<DownloadOutlined />}
            loading={exporting === 'csv'}
            disabled={exporting !== null && exporting !== 'csv'}
            onClick={() => void exportAudit('csv')}
          >
            导出 CSV
          </Button>
          <span className="kicker">单次最多 10 万条；未选范围时导出全部。</span>
        </div>
      )}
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
