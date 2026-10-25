import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  message,
} from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import type { Network, NetworkMember, OverlayTarget, OverlayTargetPermission } from '../types'

interface Props {
  network: Network | null
  writable: boolean
}

interface TargetsResponse {
  targets: OverlayTarget[]
  revision: number
}

interface PermissionFields {
  protocol?: string
  ports?: string
}

interface TargetFields {
  name: string
  real_ip: string
  allowed_user_ids: number[]
  permissions: PermissionFields[]
  enabled: boolean
}

interface SubjectOption {
  user_id: number
  username: string
}

function normalizeHostInput(value?: string): string | null {
  const raw = (value ?? '').trim()
  if (!raw) return null
  const host = raw.endsWith('/32') ? raw.slice(0, -3) : raw
  if (host.includes('/')) return null
  const parts = host.split('.')
  if (parts.length !== 4) return null
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
  }
  return `${host}/32`
}

function permissionLabel(permission: OverlayTargetPermission): string {
  const protocol = permission.protocol || 'any'
  const ports = permission.ports && permission.ports !== 'any' ? `:${permission.ports}` : ''
  return `${protocol}${ports}`
}

export default function NetworkTargets({ network, writable }: Props) {
  const { t } = useTranslation()
  const [form] = Form.useForm<TargetFields>()
  const networkID = network?.id ?? ''
  const [targets, setTargets] = useState<OverlayTarget[]>([])
  const [members, setMembers] = useState<NetworkMember[]>([])
  const [revision, setRevision] = useState(0)
  const [dirty, setDirty] = useState(false)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [open, setOpen] = useState(false)
  const [editIndex, setEditIndex] = useState<number | null>(null)
  const [err, setErr] = useState('')

  const load = useCallback(async () => {
    if (!networkID) {
      setLoading(false)
      return
    }
    setLoading(true)
    try {
      const [tr, mr] = await Promise.all([
        api<TargetsResponse>(`/v1/networks/${enc(networkID)}/targets`),
        api<{ members: NetworkMember[] }>(`/v1/networks/${enc(networkID)}/members`),
      ])
      setTargets(tr.targets ?? [])
      setMembers(mr.members ?? [])
      setRevision(tr.revision ?? 0)
      setDirty(false)
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [networkID])

  useEffect(() => {
    void load()
  }, [load])

  const subjects = useMemo<SubjectOption[]>(() => {
    const byID = new Map<number, string>()
    if (network?.owner_user_id) {
      byID.set(network.owner_user_id, network.owner_username || `#${network.owner_user_id}`)
    }
    for (const member of members) {
      byID.set(member.user_id, member.username)
    }
    return [...byID.entries()]
      .map(([user_id, username]) => ({ user_id, username }))
      .sort((a, b) => a.user_id - b.user_id)
  }, [members, network?.owner_user_id, network?.owner_username])

  const names = useMemo(() => new Map(subjects.map((s) => [s.user_id, s.username])), [subjects])

  const showAdd = () => {
    setEditIndex(null)
    form.resetFields()
    form.setFieldsValue({
      name: '',
      real_ip: '',
      allowed_user_ids: [],
      permissions: [{ protocol: 'any', ports: 'any' }],
      enabled: true,
    })
    setOpen(true)
  }

  const showEdit = (index: number) => {
    const target = targets[index]
    setEditIndex(index)
    form.setFieldsValue({
      name: target.name ?? '',
      real_ip: target.real_prefix.replace(/\/32$/, ''),
      allowed_user_ids: [...target.allowed_user_ids],
      permissions:
        target.permissions.length > 0
          ? target.permissions.map((p) => ({
              protocol: p.protocol || 'any',
              ports: p.ports || 'any',
            }))
          : [{ protocol: 'any', ports: 'any' }],
      enabled: target.enabled,
    })
    setOpen(true)
  }

  const applyTarget = async () => {
    const value = await form.validateFields()
    const name = (value.name ?? '').trim()
    if (!name) {
      message.error(t('targets.nameRequired'))
      return
    }
    const realPrefix = normalizeHostInput(value.real_ip)
    if (!realPrefix) {
      message.error(t('targets.invalidIp'))
      return
    }
    if (!value.allowed_user_ids?.length) {
      message.error(t('targets.userRequired'))
      return
    }
    if (!value.permissions?.length) {
      message.error(t('targets.permissionRequired'))
      return
    }
    const permissions: OverlayTargetPermission[] = value.permissions.map((entry) => {
      const protocol = (entry.protocol || 'any').trim()
      let ports = (entry.ports || 'any').trim() || 'any'
      if (protocol === 'any' || protocol === 'icmp') ports = 'any'
      return { protocol, ports }
    })
    const next: OverlayTarget = {
      id: editIndex === null ? undefined : targets[editIndex]?.id,
      name,
      real_prefix: realPrefix,
      allowed_user_ids: [...value.allowed_user_ids].sort((a, b) => a - b),
      permissions,
      enabled: value.enabled ?? true,
    }
    setTargets((current) => {
      const copy = [...current]
      if (editIndex === null) copy.push(next)
      else copy[editIndex] = next
      return copy
    })
    setDirty(true)
    setOpen(false)
  }

  const deleteTarget = (index: number) => {
    setTargets((current) => current.filter((_, i) => i !== index))
    setDirty(true)
  }

  const save = async () => {
    setBusy(true)
    try {
      const res = await api<TargetsResponse>(`/v1/networks/${enc(networkID)}/targets`, {
        method: 'PUT',
        body: JSON.stringify({
          targets: targets.map((target) => ({
            name: target.name,
            real_prefix: target.real_prefix,
            allowed_user_ids: target.allowed_user_ids,
            permissions: target.permissions,
            enabled: target.enabled,
          })),
        }),
      })
      setTargets(res.targets ?? [])
      setRevision(res.revision ?? 0)
      setDirty(false)
      message.success(t('targets.saved'))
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
            {t('targets.hint')}
            <span className="kicker" style={{ marginLeft: 8 }}>
              {t('targets.revision', { revision })}
            </span>
          </>
        }
      />
      {dirty && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message={t('targets.dirty')}
        />
      )}
      <Table<OverlayTarget>
        scroll={{ x: 1160 }}
        rowKey={(target, index) => (target.id ? String(target.id) : `new-${index}`)}
        size="small"
        pagination={false}
        loading={loading}
        dataSource={targets}
        locale={{ emptyText: <div className="kicker">{t('targets.empty')}</div> }}
        columns={[
          {
            title: t('targets.columns.enabled'),
            dataIndex: 'enabled',
            render: (enabled: boolean) =>
              enabled ? (
                <Tag color="green">{t('targets.enabled')}</Tag>
              ) : (
                <Tag>{t('targets.disabled')}</Tag>
              ),
          },
          {
            title: t('targets.columns.name'),
            dataIndex: 'name',
            width: 180,
            ellipsis: true,
            render: (value?: string) =>
              value ? <span>{value}</span> : <span className="kicker">—</span>,
          },
          {
            title: t('targets.columns.real'),
            dataIndex: 'real_prefix',
            render: (value: string) => <Tag className="mono">{value}</Tag>,
          },
          {
            title: t('targets.columns.virtual'),
            dataIndex: 'virtual_prefix',
            render: (value?: string) =>
              value ? <Tag className="mono">{value}</Tag> : <span className="kicker">—</span>,
          },
          {
            title: t('targets.columns.users'),
            dataIndex: 'allowed_user_ids',
            render: (ids: number[]) => (
              <Space size={[4, 4]} wrap>
                {(ids ?? []).map((id) => (
                  <Tag key={id}>{names.get(id) ?? `#${id}`}</Tag>
                ))}
              </Space>
            ),
          },
          {
            title: t('targets.columns.permissions'),
            dataIndex: 'permissions',
            render: (permissions: OverlayTargetPermission[]) => (
              <Space size={[4, 4]} wrap>
                {(permissions ?? []).map((permission, index) => (
                  <Tag key={`${permissionLabel(permission)}-${index}`} className="mono">
                    {permissionLabel(permission)}
                  </Tag>
                ))}
              </Space>
            ),
          },
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, __: OverlayTarget, index: number) => (
                    <>
                      <Button type="link" size="small" onClick={() => showEdit(index)}>
                        {t('common.edit')}
                      </Button>
                      <Popconfirm
                        title={t('targets.deleteConfirm')}
                        okText={t('common.delete')}
                        cancelText={t('common.cancel')}
                        onConfirm={() => deleteTarget(index)}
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
          <Button onClick={showAdd}>{t('targets.add')}</Button>
          <Button type="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>
            {t('common.save')}
          </Button>
          <Button disabled={!dirty} onClick={() => void load()}>
            {t('common.reset')}
          </Button>
        </Space>
      )}
      <Modal
        title={editIndex === null ? t('targets.add') : t('common.edit')}
        open={open}
        onOk={() => void applyTarget()}
        onCancel={() => setOpen(false)}
        okText={t('targets.apply')}
        cancelText={t('common.cancel')}
      >
        <Form form={form} layout="vertical" requiredMark={false}>
          <Form.Item
            label={t('targets.name')}
            name="name"
            extra={t('targets.nameExtra')}
            rules={[
              { required: true, whitespace: true, message: t('targets.nameRequired') },
              { max: 64, message: t('targets.nameTooLong') },
            ]}
          >
            <Input placeholder={t('targets.namePlaceholder')} maxLength={64} />
          </Form.Item>
          <Form.Item
            label={t('targets.realAddress')}
            name="real_ip"
            extra={t('targets.realAddressExtra')}
            rules={[
              { required: true, message: t('targets.realRequired') },
              {
                validator: async (_, value) => {
                  if (!value || normalizeHostInput(String(value))) return
                  throw new Error(t('targets.invalidIp'))
                },
              },
            ]}
          >
            <Input placeholder="192.168.31.90" className="mono" />
          </Form.Item>
          <Form.Item
            label={t('targets.allowedUsers')}
            name="allowed_user_ids"
            extra={t('targets.allowedUsersExtra')}
            rules={[{ required: true, message: t('targets.userRequired') }]}
          >
            <Select
              mode="multiple"
              optionFilterProp="label"
              placeholder={t('targets.allowedUsersPlaceholder')}
              options={subjects.map((subject) => ({
                value: subject.user_id,
                label: `${subject.username} (#${subject.user_id})`,
              }))}
            />
          </Form.Item>
          <Form.List
            name="permissions"
            rules={[
              {
                validator: async (_, value) => {
                  if (value && value.length > 0) return
                  throw new Error(t('targets.permissionRequired'))
                },
              },
            ]}
          >
            {(fields, { add, remove }, { errors }) => (
              <>
                <div className="kicker" style={{ marginBottom: 6 }}>
                  {t('targets.permissions')}
                </div>
                {fields.map(({ key, name, ...restField }) => (
                  <Space key={key} align="baseline" style={{ display: 'flex', marginBottom: 8 }}>
                    <Form.Item
                      {...restField}
                      name={[name, 'protocol']}
                      rules={[{ required: true, message: t('targets.protocolRequired') }]}
                      style={{ marginBottom: 0 }}
                    >
                      <Select
                        style={{ width: 130 }}
                        options={['any', 'tcp', 'udp', 'icmp'].map((value) => ({
                          value,
                          label: value,
                        }))}
                      />
                    </Form.Item>
                    <Form.Item {...restField} name={[name, 'ports']} style={{ marginBottom: 0 }}>
                      <Input placeholder={t('targets.portsPlaceholder')} className="mono" style={{ width: 190 }} />
                    </Form.Item>
                    {fields.length > 1 && (
                      <Button type="link" danger onClick={() => remove(name)}>
                        {t('common.delete')}
                      </Button>
                    )}
                  </Space>
                ))}
                <Button type="dashed" block onClick={() => add({ protocol: 'any', ports: 'any' })}>
                  {t('targets.addPermission')}
                </Button>
                <Form.ErrorList errors={errors} />
              </>
            )}
          </Form.List>
          <Form.Item
            label={t('targets.enabledLabel')}
            name="enabled"
            valuePropName="checked"
            style={{ marginTop: 16 }}
          >
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </>
  )
}
