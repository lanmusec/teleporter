import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  DatePicker,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { DownloadOutlined, ReloadOutlined, SearchOutlined } from '@ant-design/icons'
import { usePlatform } from '../../platform'
import { buildPlatformQuery, platformErrorMessage } from '../../platform-api'
import {
  AUDIT_EXPORT_TRUNCATED_WARNING,
  downloadAuditExport,
  type AuditExportFormat,
} from '../../audit-export'
import type { AuditEvent } from '../../types'
import { fmtTime } from '../../utils'

interface FilterFields {
  scope?: string
  team_id?: number | null
  actor?: string
  action?: string
}

interface AppliedFilters {
  scope: string
  teamId: number | null
  actor: string
  action: string
}

const EMPTY_FILTERS: AppliedFilters = { scope: '', teamId: null, actor: '', action: '' }

function detailText(detail: unknown): string {
  if (detail === null || detail === undefined) return ''
  if (typeof detail === 'string') return detail
  try {
    return JSON.stringify(detail, null, 2)
  } catch {
    return String(detail)
  }
}

function scopeTag(scope?: string) {
  switch (scope) {
    case 'platform':
      return <Tag color="purple">platform</Tag>
    case 'team':
      return <Tag color="blue">team</Tag>
    case 'account':
      return <Tag color="geekblue">account</Tag>
    default:
      return <span className="kicker">—</span>
  }
}

export default function PlatformAuditPage() {
  const { platformApi, runWithStepUp } = usePlatform()
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [nextBeforeId, setNextBeforeId] = useState<number | undefined>()
  const [limit, setLimit] = useState(50)
  const [pageIndex, setPageIndex] = useState(0)
  const [cursors, setCursors] = useState<number[]>([])
  const [filters, setFilters] = useState<AppliedFilters>(EMPTY_FILTERS)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [exporting, setExporting] = useState<AuditExportFormat | null>(null)
  const [exportRange, setExportRange] = useState<[string, string] | null>(null)
  const [form] = Form.useForm<FilterFields>()

  const beforeId = pageIndex === 0 ? undefined : cursors[pageIndex - 1]

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const qs = buildPlatformQuery({
        scope: filters.scope || undefined,
        team_id: filters.teamId ?? undefined,
        actor: filters.actor || undefined,
        action: filters.action || undefined,
        limit,
        before_id: beforeId,
      })
      const res = await platformApi<{ events: AuditEvent[]; next_before_id?: number }>(
        `/v1/platform/audit${qs}`,
      )
      const list = res.events ?? []
      setEvents(list)
      const last = list[list.length - 1]
      const fallback =
        list.length === limit && last && Number.isFinite(Number(last.id))
          ? Number(last.id)
          : undefined
      setNextBeforeId(typeof res.next_before_id === 'number' ? res.next_before_id : fallback)
      setErr('')
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [platformApi, filters, limit, beforeId])

  useEffect(() => {
    void load()
  }, [load])

  const applyFilters = () => {
    const v = form.getFieldsValue()
    setPageIndex(0)
    setCursors([])
    setFilters({
      scope: v.scope ?? '',
      teamId: typeof v.team_id === 'number' ? v.team_id : null,
      actor: (v.actor ?? '').trim(),
      action: (v.action ?? '').trim(),
    })
  }

  const resetFilters = () => {
    form.resetFields()
    setPageIndex(0)
    setCursors([])
    setFilters({ ...EMPTY_FILTERS })
  }

  const nextPage = () => {
    if (nextBeforeId === undefined) return
    setCursors((prev) => {
      const copy = [...prev]
      copy[pageIndex] = nextBeforeId
      return copy
    })
    setPageIndex((i) => i + 1)
  }

  const prevPage = () => {
    setPageIndex((i) => Math.max(0, i - 1))
  }

  const exportAudit = async (format: AuditExportFormat) => {
    setExporting(format)
    setErr('')
    try {
      // 导出端点支持 scope/team_id/from/to；actor/action 仅用于列表过滤。
      // 403 step_up_required 由 runWithStepUp 复用平台二次验证弹窗后重试一次。
      const result = await runWithStepUp(() =>
        downloadAuditExport({
          path: '/v1/platform/audit/export',
          format,
          params: {
            scope: filters.scope || undefined,
            team_id: filters.teamId ?? undefined,
            from: exportRange?.[0] || undefined,
            to: exportRange?.[1] || undefined,
          },
          fallbackFilename: `teleporter-audit-platform.${format}`,
        }),
      )
      if (result.truncated) {
        message.warning({
          content: AUDIT_EXPORT_TRUNCATED_WARNING,
          key: 'audit-export-truncated',
        })
      }
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setExporting(null)
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        平台审计
      </Typography.Title>
      <div className="kicker" style={{ marginBottom: 12 }}>
        append-only 审计日志，覆盖平台操作（scope=platform）与租户事件。actor 与 action
        为精确匹配；按事件 ID 倒序游标分页。
      </div>
      <Card size="small" style={{ marginBottom: 12 }}>
        <Form<FilterFields> form={form} layout="inline" onFinish={applyFilters}>
          <Form.Item label="范围" name="scope">
            <Select
              allowClear
              placeholder="全部"
              style={{ width: 120 }}
              options={[
                { value: 'platform', label: 'platform' },
                { value: 'team', label: 'team' },
                { value: 'account', label: 'account' },
              ]}
            />
          </Form.Item>
          <Form.Item label="团队 ID" name="team_id">
            <InputNumber min={1} placeholder="可选" style={{ width: 110 }} />
          </Form.Item>
          <Form.Item label="操作者" name="actor">
            <Input placeholder="精确用户名" allowClear style={{ width: 160 }} />
          </Form.Item>
          <Form.Item label="动作" name="action">
            <Input placeholder="如 platform.user.disable" allowClear style={{ width: 220 }} />
          </Form.Item>
          <Form.Item>
            <Space>
              <Button type="primary" size="small" htmlType="submit" icon={<SearchOutlined />}>
                查询
              </Button>
              <Button size="small" onClick={resetFilters}>
                重置
              </Button>
              <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
                刷新
              </Button>
            </Space>
          </Form.Item>
        </Form>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            gap: 8,
            marginTop: 12,
            paddingTop: 12,
            borderTop: '1px solid rgba(5, 5, 5, 0.06)',
          }}
        >
          <span className="kicker">导出当前范围/团队筛选，可选时间范围：</span>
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
          <span className="kicker">操作者/动作筛选不适用于导出；单次最多 10 万条。</span>
        </div>
      </Card>

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Table<AuditEvent>
        rowKey={(r) => String(r.id)}
        size="small"
        loading={loading}
        pagination={false}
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
            title: '范围',
            key: 'scope',
            width: 130,
            render: (_, r) => (
              <Space size={4} wrap>
                {scopeTag(r.scope)}
                {r.team_id ? <span className="kicker mono">#{r.team_id}</span> : null}
              </Space>
            ),
          },
          {
            title: '操作者',
            dataIndex: 'actor',
            width: 190,
            render: (_: string, r) => (
              <Space size={4} wrap>
                <span>{r.actor || (r.actor_user_id ? `用户 #${r.actor_user_id}` : '系统')}</span>
                {(r.roles ?? []).map((x) => (
                  <Tag key={x}>{x}</Tag>
                ))}
              </Space>
            ),
          },
          { title: '动作', dataIndex: 'action', width: 220 },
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

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          marginTop: 12,
          flexWrap: 'wrap',
        }}
      >
        <span className="kicker">每页最多 200 条；翻页基于 before_id 游标。</span>
        <Space>
          <Select
            size="small"
            value={limit}
            style={{ width: 100 }}
            options={[20, 50, 100, 200].map((n) => ({ value: n, label: `${n} 条/页` }))}
            onChange={(n) => {
              setLimit(n)
              setPageIndex(0)
              setCursors([])
            }}
          />
          <Button size="small" disabled={pageIndex === 0} onClick={prevPage}>
            上一页
          </Button>
          <span className="kicker">第 {pageIndex + 1} 页</span>
          <Button size="small" disabled={nextBeforeId === undefined} onClick={nextPage}>
            下一页
          </Button>
        </Space>
      </div>
    </>
  )
}
