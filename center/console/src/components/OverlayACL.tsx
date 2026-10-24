import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  DatePicker,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  message,
} from 'antd'
import dayjs, { type Dayjs } from 'dayjs'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import type { OverlayRule } from '../types'

interface Props {
  network: string
  writable: boolean
}

interface RuleFields {
  device_ids?: string
  src_prefix?: string
  dest_prefix: string
  protocol: string
  ports?: string
  action: 'allow' | 'deny'
  enabled: boolean
  priority: number
  not_before?: Dayjs | null
  not_after?: Dayjs | null
}

interface ACLResponse {
  rules: OverlayRule[]
  revision: number
}

function formatWindow(rule: OverlayRule): string {
  if (!rule.not_before && !rule.not_after) return '—'
  const fmt = (sec?: number) => (sec ? dayjs.unix(sec).format('YYYY-MM-DD HH:mm') : '∞')
  return `${fmt(rule.not_before)} → ${fmt(rule.not_after)}`
}

export default function OverlayACL({ network, writable }: Props) {
  const { t } = useTranslation()
  const [form] = Form.useForm<RuleFields>()
  const [rules, setRules] = useState<OverlayRule[]>([])
  const [revision, setRevision] = useState(0)
  const [dirty, setDirty] = useState(false)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [open, setOpen] = useState(false)
  const [editIndex, setEditIndex] = useState<number | null>(null)
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<ACLResponse>(`/v1/networks/${enc(network)}/overlay-acl`)
      setRules(res.rules ?? [])
      setRevision(res.revision ?? 0)
      setDirty(false)
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [network])

  useEffect(() => {
    void load()
  }, [load])

  const showAdd = () => {
    setEditIndex(null)
    form.resetFields()
    form.setFieldsValue({
      protocol: 'any',
      action: 'allow',
      enabled: true,
      priority: 0,
      device_ids: '',
      src_prefix: '',
      dest_prefix: '',
      ports: '',
      not_before: null,
      not_after: null,
    })
    setOpen(true)
  }

  const showEdit = (index: number) => {
    const rule = rules[index]
    setEditIndex(index)
    form.setFieldsValue({
      device_ids: (rule.device_ids ?? []).join(','),
      src_prefix: rule.src_prefix ?? '',
      dest_prefix: rule.dest_prefix,
      protocol: rule.protocol || 'any',
      ports: rule.ports ?? '',
      action: rule.action,
      enabled: rule.enabled,
      priority: rule.priority ?? 0,
      not_before: rule.not_before ? dayjs.unix(rule.not_before) : null,
      not_after: rule.not_after ? dayjs.unix(rule.not_after) : null,
    })
    setOpen(true)
  }

  const applyRule = async () => {
    const v = await form.validateFields()
    const devices = (v.device_ids ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => Number(s))
    if (devices.some((n) => !Number.isInteger(n) || n <= 0)) {
      message.error(t('overlayAcl.invalidDevices'))
      return
    }
    if (v.not_before && v.not_after && !v.not_after.isAfter(v.not_before)) {
      message.error(t('overlayAcl.invalidWindow'))
      return
    }
    const rule: OverlayRule = {
      device_ids: devices.length ? devices : undefined,
      src_prefix: v.src_prefix?.trim() || undefined,
      dest_prefix: v.dest_prefix.trim(),
      protocol: v.protocol || 'any',
      ports: v.ports?.trim() || undefined,
      action: v.action,
      enabled: v.enabled ?? true,
      priority: v.priority ?? 0,
      not_before: v.not_before ? v.not_before.unix() : undefined,
      not_after: v.not_after ? v.not_after.unix() : undefined,
    }
    setRules((current) => {
      const next = [...current]
      if (editIndex === null) next.push(rule)
      else next[editIndex] = { ...current[editIndex], ...rule }
      return next
    })
    setDirty(true)
    setOpen(false)
  }

  const deleteRule = (index: number) => {
    setRules((current) => current.filter((_, i) => i !== index))
    setDirty(true)
  }

  const save = async () => {
    setBusy(true)
    try {
      const res = await api<ACLResponse>(`/v1/networks/${enc(network)}/overlay-acl`, {
        method: 'PUT',
        body: JSON.stringify({
          rules: rules.map(({ id: _id, revision: _rev, network_uid: _uid, ...rule }) => rule),
        }),
      })
      setRules(res.rules ?? [])
      setRevision(res.revision ?? 0)
      setDirty(false)
      message.success(t('overlayAcl.saved'))
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 12 }}
        message={
          <>
            {t('overlayAcl.hint')}
            <span className="kicker" style={{ marginLeft: 8 }}>
              {t('overlayAcl.revision', { revision })}
            </span>
          </>
        }
      />
      {dirty && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message={t('overlayAcl.dirty')}
        />
      )}
      <Table<OverlayRule>
        scroll={{ x: 980 }}
        rowKey={(r, i) => String(r.id ?? `new-${i}`)}
        size="small"
        pagination={false}
        loading={loading}
        dataSource={rules}
        locale={{ emptyText: <div className="kicker">{t('overlayAcl.empty')}</div> }}
        columns={[
          {
            title: t('overlayAcl.columns.action'),
            dataIndex: 'action',
            render: (v: string) =>
              v === 'allow' ? <Tag color="green">{t('overlayAcl.allow')}</Tag> : <Tag color="red">{t('overlayAcl.deny')}</Tag>,
          },
          {
            title: t('overlayAcl.columns.priority'),
            dataIndex: 'priority',
            render: (v?: number) => <span className="mono">{v ?? 0}</span>,
          },
          {
            title: t('overlayAcl.columns.source'),
            dataIndex: 'src_prefix',
            render: (v?: string) => <span className="mono">{v || t('common.any')}</span>,
          },
          {
            title: t('overlayAcl.columns.destination'),
            dataIndex: 'dest_prefix',
            render: (v: string) => <Tag className="mono">{v}</Tag>,
          },
          {
            title: t('overlayAcl.columns.protocol'),
            dataIndex: 'protocol',
            render: (v?: string, r?: OverlayRule) =>
              `${v || 'any'}${r?.ports ? `:${r.ports}` : ''}`,
          },
          {
            title: t('overlayAcl.columns.devices'),
            dataIndex: 'device_ids',
            render: (v?: number[]) => (v?.length ? v.join(',') : t('overlayAcl.allDevices')),
          },
          {
            title: t('overlayAcl.columns.window'),
            key: 'window',
            render: (_, r) => <span className="kicker">{formatWindow(r)}</span>,
          },
          {
            title: t('overlayAcl.columns.status'),
            dataIndex: 'enabled',
            render: (v: boolean) =>
              v ? (
                <Tag color="green">{t('overlayAcl.statusEnabled')}</Tag>
              ) : (
                <Tag>{t('overlayAcl.statusDisabled')}</Tag>
              ),
          },
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, __: OverlayRule, index: number) => (
                    <>
                      <Button type="link" size="small" onClick={() => showEdit(index)}>
                        {t('common.edit')}
                      </Button>
                      <Popconfirm
                        title={t('overlayAcl.deleteConfirm')}
                        okText={t('common.delete')}
                        cancelText={t('common.cancel')}
                        onConfirm={() => deleteRule(index)}
                      >
                        <Button type="link" size="small" danger>
                          {t('common.delete')}
                        </Button>
                      </Popconfirm>
                    </>
                  ),
                },
              ]
            : []),
        ]}
      />
      {writable && (
        <Space style={{ paddingTop: 12 }}>
          <Button onClick={showAdd}>{t('overlayAcl.add')}</Button>
          <Button type="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>
            {t('common.save')}
          </Button>
          <Button disabled={!dirty} onClick={() => void load()}>
            {t('common.reset')}
          </Button>
        </Space>
      )}
      <Modal
        title={editIndex === null ? t('overlayAcl.add') : t('common.edit')}
        open={open}
        onOk={() => void applyRule()}
        onCancel={() => setOpen(false)}
        okText={t('overlayAcl.apply')}
        cancelText={t('common.cancel')}
      >
        <Form form={form} layout="vertical" requiredMark={false}>
          <div style={{ display: 'flex', gap: 12 }}>
            <Form.Item label={t('overlayAcl.columns.action')} name="action" style={{ flex: 1 }}>
              <Select
                options={[
                  { value: 'allow', label: t('overlayAcl.allow') },
                  { value: 'deny', label: t('overlayAcl.deny') },
                ]}
              />
            </Form.Item>
            <Form.Item label={t('overlayAcl.columns.priority')} name="priority" style={{ flex: 1 }}>
              <InputNumber min={0} max={4294967295} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item label={t('overlayAcl.enabled')} name="enabled" valuePropName="checked" style={{ flex: 1 }}>
              <Switch />
            </Form.Item>
          </div>
          <Form.Item
            label={t('overlayAcl.columns.destination')}
            name="dest_prefix"
            rules={[{ required: true, message: t('overlayAcl.destRequired') }]}
          >
            <Input placeholder="10.241.0.80/32" className="mono" />
          </Form.Item>
          <div style={{ display: 'flex', gap: 12 }}>
            <Form.Item label={t('overlayAcl.columns.source')} name="src_prefix" style={{ flex: 1 }}>
              <Input placeholder="10.240.0.1/32" className="mono" />
            </Form.Item>
            <Form.Item label={t('overlayAcl.columns.protocol')} name="protocol" style={{ flex: 1 }}>
              <Select
                options={['any', 'tcp', 'udp', 'icmp'].map((v) => ({ value: v, label: v }))}
              />
            </Form.Item>
          </div>
          <div style={{ display: 'flex', gap: 12 }}>
            <Form.Item label={t('overlayAcl.ports')} name="ports" style={{ flex: 1 }}>
              <Input placeholder="443" className="mono" />
            </Form.Item>
            <Form.Item label={t('overlayAcl.columns.devices')} name="device_ids" style={{ flex: 1 }}>
              <Input placeholder="1,2" className="mono" />
            </Form.Item>
          </div>
          <div style={{ display: 'flex', gap: 12 }}>
            <Form.Item
              label={t('overlayAcl.notBefore')}
              name="not_before"
              style={{ flex: 1 }}
              extra={t('overlayAcl.windowExtra')}
            >
              <DatePicker showTime style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item label={t('overlayAcl.notAfter')} name="not_after" style={{ flex: 1 }}>
              <DatePicker showTime style={{ width: '100%' }} />
            </Form.Item>
          </div>
        </Form>
      </Modal>
    </>
  )
}
