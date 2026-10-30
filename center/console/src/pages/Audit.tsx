import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  DatePicker,
  Form,
  Input,
  Select,
  Space,
  Table,
  Tag,
  message,
} from 'antd'
import { DownloadOutlined, ReloadOutlined, SearchOutlined } from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { apiErrorCode } from '../auth-utils'
import PageHeader from '../components/PageHeader'
import {
  auditExportErrorMessage,
  auditExportTruncatedWarning,
  buildQuery,
  downloadAuditExport,
  type AuditExportFormat,
} from '../audit-export'
import { translate } from '../i18n'
import type { AuditEvent } from '../types'
import { fmtTime } from '../utils'

interface FilterFields {
  actor?: string
  action?: string
}

interface AppliedFilters {
  actor: string
  action: string
}

const EMPTY_FILTERS: AppliedFilters = { actor: '', action: '' }

const AUDIT_ERROR_KEYS: Record<string, string> = {
  forbidden: 'audit.errors.forbidden',
  unauthorized: 'audit.errors.unauthorized',
  invalid_limit: 'audit.errors.invalidLimit',
  invalid_before_id: 'audit.errors.invalidBeforeId',
  not_found: 'audit.errors.notFound',
}

function auditErrorMessage(err: unknown): string {
  const key = AUDIT_ERROR_KEYS[apiErrorCode(err)]
  if (key) return translate(key)
  return (err as Error)?.message || translate('audit.errors.loadFailed')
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

export default function Audit() {
  const { t } = useTranslation()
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
      const qs = buildQuery({
        actor: filters.actor || undefined,
        action: filters.action || undefined,
        limit,
        before_id: beforeId,
      })
      const res = await api<{ events: AuditEvent[]; next_before_id?: number }>(`/v1/audit${qs}`)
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
      setErr(auditErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [filters, limit, beforeId])

  useEffect(() => {
    void load()
  }, [load])

  const applyFilters = () => {
    const v = form.getFieldsValue()
    setPageIndex(0)
    setCursors([])
    setFilters({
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
      // The export endpoint supports from/to; actor/action only filter the list.
      const result = await downloadAuditExport({
        path: '/v1/audit/export',
        format,
        params: {
          from: exportRange?.[0] || undefined,
          to: exportRange?.[1] || undefined,
        },
        fallbackFilename: `teleporter-audit.${format}`,
      })
      if (result.truncated) {
        message.warning({
          content: auditExportTruncatedWarning(),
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
      <PageHeader
        eyebrow={t('eyebrow.audit')}
        title={t('audit.title')}
        description={t('audit.description')}
      />
      <Card size="small" style={{ marginBottom: 12 }}>
        <Form<FilterFields> form={form} layout="inline" onFinish={applyFilters}>
          <Form.Item label={t('audit.actor')} name="actor">
            <Input placeholder={t('audit.actorPlaceholder')} allowClear style={{ width: 180 }} />
          </Form.Item>
          <Form.Item label={t('audit.action')} name="action">
            <Input placeholder={t('audit.actionPlaceholder')} allowClear style={{ width: 240 }} />
          </Form.Item>
          <Form.Item>
            <Space>
              <Button type="primary" size="small" htmlType="submit" icon={<SearchOutlined />}>
                {t('audit.search')}
              </Button>
              <Button size="small" onClick={resetFilters}>
                {t('common.reset')}
              </Button>
              <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
                {t('common.refresh')}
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
          <span className="kicker">{t('audit.exportLabel')}</span>
          <DatePicker.RangePicker
            size="small"
            format="YYYY-MM-DD"
            allowClear
            placeholder={[t('audit.startDate'), t('audit.endDate')]}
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
            {t('audit.exportJsonl')}
          </Button>
          <Button
            size="small"
            icon={<DownloadOutlined />}
            loading={exporting === 'csv'}
            disabled={exporting !== null && exporting !== 'csv'}
            onClick={() => void exportAudit('csv')}
          >
            {t('audit.exportCsv')}
          </Button>
          <span className="kicker">{t('audit.exportNote')}</span>
        </div>
      </Card>

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Table<AuditEvent>
        scroll={{ x: 760 }}
        rowKey={(r) => String(r.id)}
        size="small"
        loading={loading}
        pagination={false}
        dataSource={events}
        locale={{ emptyText: <div className="kicker">{t('audit.empty')}</div> }}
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
            title: t('audit.time'),
            dataIndex: 'at',
            width: 150,
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          {
            title: t('audit.actor'),
            dataIndex: 'actor',
            width: 190,
            render: (_: string, r) => (
              <Space size={4} wrap>
                <span>
                  {r.actor ||
                    (r.actor_user_id
                      ? translate('common.userNumber', { id: r.actor_user_id })
                      : t('common.system'))}
                </span>
                {(r.roles ?? []).map((x) => (
                  <Tag key={x}>{x}</Tag>
                ))}
              </Space>
            ),
          },
          { title: t('audit.action'), dataIndex: 'action', width: 220 },
          {
            title: t('audit.target'),
            dataIndex: 'target',
            ellipsis: true,
            render: (v: string) => (v ? <span className="mono">{v}</span> : <span className="kicker">{t('common.none')}</span>),
          },
          {
            title: t('audit.method'),
            dataIndex: 'method',
            width: 90,
            render: (v: string) => (v ? <Tag className="mono">{v}</Tag> : <span className="kicker">{t('common.none')}</span>),
          },
          {
            title: 'IP',
            dataIndex: 'ip',
            width: 140,
            render: (v?: string) => (v ? <span className="mono">{v}</span> : <span className="kicker">{t('common.none')}</span>),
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
        <span className="kicker">{t('audit.pagerNote')}</span>
        <Space>
          <Select
            size="small"
            value={limit}
            style={{ width: 100 }}
            options={[20, 50, 100, 200].map((n) => ({
              value: n,
              label: t('audit.perPage', { count: n }),
            }))}
            onChange={(n) => {
              setLimit(n)
              setPageIndex(0)
              setCursors([])
            }}
          />
          <Button size="small" disabled={pageIndex === 0} onClick={prevPage}>
            {t('audit.prev')}
          </Button>
          <span className="kicker">{t('audit.pageInfo', { page: pageIndex + 1 })}</span>
          <Button size="small" disabled={nextBeforeId === undefined} onClick={nextPage}>
            {t('audit.next')}
          </Button>
        </Space>
      </div>
    </>
  )
}
