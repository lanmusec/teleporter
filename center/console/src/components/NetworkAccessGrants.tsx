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
  Typography,
  message,
} from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import {
  defaultAccessGrantOwner,
  filterAccessGrantsBySite,
  siteOptions,
  accessGrantAccess,
  accessGrantSiteLabel,
} from '../multisite'
import type {
  Network,
  NetworkMember,
  NetworkOverlay,
  OverlayGateway,
  OverlayAccessGrant,
  OverlayAccessGrantPermission,
} from '../types'

interface Props {
  network: Network | null
  writable: boolean
}

interface AccessGrantsResponse {
  access_grants: OverlayAccessGrant[]
  revision: number
}

interface PermissionFields {
  protocol?: string
  ports?: string
}

interface AccessGrantFields {
  name: string
  gateway_peer_id?: string
  real_ip: string
  allowed_user_ids: number[]
  permissions: PermissionFields[]
  enabled: boolean
}

interface AccessGrantRow {
  grant: OverlayAccessGrant
  index: number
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

function permissionLabel(permission: OverlayAccessGrantPermission): string {
  const protocol = permission.protocol || 'any'
  const ports = permission.ports && permission.ports !== 'any' ? `:${permission.ports}` : ''
  return `${protocol}${ports}`
}

export default function NetworkAccessGrants({ network, writable }: Props) {
  const { t } = useTranslation()
  const [form] = Form.useForm<AccessGrantFields>()
  const networkID = network?.id ?? ''
  const [accessGrants, setAccessGrants] = useState<OverlayAccessGrant[]>([])
  const [members, setMembers] = useState<NetworkMember[]>([])
  const [sites, setSites] = useState<OverlayGateway[]>([])
  const [siteFilter, setSiteFilter] = useState<string>()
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
        api<AccessGrantsResponse>(`/v1/networks/${enc(networkID)}/access-grants`),
        api<{ members: NetworkMember[] }>(`/v1/networks/${enc(networkID)}/members`),
      ])
      setAccessGrants(tr.access_grants ?? [])
      setMembers(mr.members ?? [])
      setRevision(tr.revision ?? 0)
      setDirty(false)
      setErr('')
      try {
        const overlay = await api<NetworkOverlay>(`/v1/networks/${enc(networkID)}/overlay`)
        setSites(overlay.gateways ?? [])
      } catch {
        // Access-grant editing still works for existing rows; only the site selector
        // is unavailable when the overlay view cannot be read.
        setSites([])
      }
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [networkID])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    setSiteFilter(undefined)
  }, [networkID])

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
  const siteChoices = useMemo(() => siteOptions(sites), [sites])
  const visibleAccessGrants = useMemo(
    () => filterAccessGrantsBySite(accessGrants, siteFilter),
    [accessGrants, siteFilter],
  )
  const accessGrantRows = useMemo<AccessGrantRow[]>(
    () => visibleAccessGrants.map((grant) => ({ grant, index: accessGrants.indexOf(grant) })),
    [accessGrants, visibleAccessGrants],
  )
  const hasMissingOwners = useMemo(
    () => accessGrants.some((grant) => !grant.gateway_peer_id),
    [accessGrants],
  )
  const editingAccessGrant = editIndex === null ? null : accessGrants[editIndex]
  const ownerMissing = Boolean(editingAccessGrant && !editingAccessGrant.gateway_peer_id)

  const showAdd = () => {
    if (sites.length === 0) {
      message.warning(t('accessGrants.noSites'))
      return
    }
    setEditIndex(null)
    form.resetFields()
    form.setFieldsValue({
      name: '',
      gateway_peer_id: defaultAccessGrantOwner(sites),
      real_ip: '',
      allowed_user_ids: [],
      permissions: [{ protocol: 'any', ports: 'any' }],
      enabled: true,
    })
    setOpen(true)
  }

  const showEdit = (index: number) => {
    const grant = accessGrants[index]
    setEditIndex(index)
    form.setFieldsValue({
      name: grant.name ?? '',
      gateway_peer_id: defaultAccessGrantOwner(sites, grant.gateway_peer_id),
      real_ip: grant.real_prefix.replace(/\/32$/, ''),
      allowed_user_ids: [...grant.allowed_user_ids],
      permissions:
        grant.permissions.length > 0
          ? grant.permissions.map((p) => ({
              protocol: p.protocol || 'any',
              ports: p.ports || 'any',
            }))
          : [{ protocol: 'any', ports: 'any' }],
      enabled: grant.enabled,
    })
    setOpen(true)
  }

  const applyAccessGrant = async () => {
    const value = await form.validateFields()
    const name = (value.name ?? '').trim()
    if (!name) {
      message.error(t('accessGrants.nameRequired'))
      return
    }
    const realPrefix = normalizeHostInput(value.real_ip)
    if (!realPrefix) {
      message.error(t('accessGrants.invalidIp'))
      return
    }
    const gatewayPeerID = (value.gateway_peer_id ?? '').trim()
    if (!gatewayPeerID) {
      message.error(t('accessGrants.siteRequired'))
      return
    }
    if (!value.allowed_user_ids?.length) {
      message.error(t('accessGrants.userRequired'))
      return
    }
    if (!value.permissions?.length) {
      message.error(t('accessGrants.permissionRequired'))
      return
    }
    const permissions: OverlayAccessGrantPermission[] = value.permissions.map((entry) => {
      const protocol = (entry.protocol || 'any').trim()
      let ports = (entry.ports || 'any').trim() || 'any'
      if (protocol === 'any' || protocol === 'icmp') ports = 'any'
      return { protocol, ports }
    })
    const previous = editIndex === null ? undefined : accessGrants[editIndex]
    const keepMapping =
      previous?.gateway_peer_id === gatewayPeerID && previous?.real_prefix === realPrefix
    const next: OverlayAccessGrant = {
      ...(keepMapping ? previous : {}),
      id: previous?.id,
      name,
      gateway_peer_id: gatewayPeerID,
      real_prefix: realPrefix,
      allowed_user_ids: [...value.allowed_user_ids].sort((a, b) => a - b),
      permissions,
      enabled: value.enabled ?? true,
    }
    setAccessGrants((current) => {
      const copy = [...current]
      if (editIndex === null) copy.push(next)
      else copy[editIndex] = next
      return copy
    })
    setDirty(true)
    setOpen(false)
  }

  const deleteAccessGrant = (index: number) => {
    setAccessGrants((current) => current.filter((_, i) => i !== index))
    setDirty(true)
  }

  const save = async () => {
    setBusy(true)
    try {
      const res = await api<AccessGrantsResponse>(`/v1/networks/${enc(networkID)}/access-grants`, {
        method: 'PUT',
        body: JSON.stringify({
          access_grants: accessGrants.map((grant) => ({
            name: grant.name,
            gateway_peer_id: grant.gateway_peer_id,
            real_prefix: grant.real_prefix,
            allowed_user_ids: grant.allowed_user_ids,
            permissions: grant.permissions,
            enabled: grant.enabled,
          })),
        }),
      })
      setAccessGrants(res.access_grants ?? [])
      setRevision(res.revision ?? 0)
      setDirty(false)
      message.success(t('accessGrants.saved'))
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
            {t('accessGrants.hint')}
            <span className="kicker" style={{ marginLeft: 8 }}>
              {t('accessGrants.revision', { revision })}
            </span>
          </>
        }
      />
      {dirty && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message={t('accessGrants.dirty')}
        />
      )}
      {hasMissingOwners && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message={t('accessGrants.ownerMissing')}
        />
      )}
      {sites.length > 1 && (
        <Space style={{ marginBottom: 12 }}>
          <span className="kicker">{t('accessGrants.siteFilter')}</span>
          <Select
            allowClear
            showSearch
            size="small"
            optionFilterProp="label"
            style={{ minWidth: 240 }}
            placeholder={t('accessGrants.allSites')}
            value={siteFilter}
            onChange={(value?: string) => setSiteFilter(value)}
            options={siteChoices}
          />
        </Space>
      )}
      <Table<AccessGrantRow>
        scroll={{ x: 1420 }}
        rowKey={(row) => (row.grant.id ? String(row.grant.id) : `new-${row.index}`)}
        size="small"
        pagination={false}
        loading={loading}
        dataSource={accessGrantRows}
        locale={{
          emptyText: (
            <div className="kicker">
              {siteFilter ? t('accessGrants.filterEmpty') : t('accessGrants.empty')}
            </div>
          ),
        }}
        columns={[
          {
            title: t('accessGrants.columns.enabled'),
            key: 'enabled',
            render: (_, row) =>
              row.grant.enabled ? (
                <Tag color="green">{t('accessGrants.enabled')}</Tag>
              ) : (
                <Tag>{t('accessGrants.disabled')}</Tag>
              ),
          },
          {
            title: t('accessGrants.columns.name'),
            key: 'name',
            width: 180,
            ellipsis: true,
            render: (_, row) =>
              row.grant.name ? <span>{row.grant.name}</span> : <span className="kicker">—</span>,
          },
          {
            title: t('accessGrants.columns.site'),
            key: 'site',
            width: 230,
            render: (_, row) => (
              <Space size={[4, 4]} wrap>
                {row.grant.gateway_peer_id ? (
                  <Typography.Text
                    copyable={{ text: row.grant.gateway_peer_id }}
                  >
                    {accessGrantSiteLabel(row.grant)}
                  </Typography.Text>
                ) : (
                  <Tag color="orange">{t('accessGrants.noOwner')}</Tag>
                )}
                {row.grant.site_online === false && (
                  <Tag color="red">{t('accessGrants.siteOffline')}</Tag>
                )}
              </Space>
            ),
          },
          {
            title: t('accessGrants.columns.real'),
            key: 'real',
            render: (_, row) => <Tag className="mono">{row.grant.real_prefix}</Tag>,
          },
          {
            title: t('accessGrants.columns.virtual'),
            key: 'virtual',
            render: (_, row) =>
              row.grant.virtual_prefix ? (
                <Tag className="mono">{row.grant.virtual_prefix}</Tag>
              ) : (
                <span className="kicker">—</span>
              ),
          },
          {
            title: t('accessGrants.columns.access'),
            key: 'access',
            width: 230,
            render: (_, row) => {
              const access = accessGrantAccess(row.grant)
              if (access.unavailable) {
                return (
                  <Space direction="vertical" size={2}>
                    <Tag color="red" title={row.grant.unavailable_reason}>
                      {t('accessGrants.unavailable')}
                    </Tag>
                    {row.grant.unavailable_reason && (
                      <span className="kicker">{row.grant.unavailable_reason}</span>
                    )}
                  </Space>
                )
              }
              return (
                <Space direction="vertical" size={2}>
                  <Space size={4} wrap>
                    <Tag color={access.mode === 'virtual' ? 'orange' : 'blue'}>
                      {access.mode === 'virtual'
                        ? t('networkDetail.overlay.modeVirtual')
                        : t('networkDetail.overlay.modeReal')}
                    </Tag>
                    {row.grant.conflict && (
                      <Tag color="red" title={row.grant.conflict_group}>
                        {t('accessGrants.conflict')}
                      </Tag>
                    )}
                  </Space>
                  {access.address ? (
                    <Typography.Text className="mono" copyable={{ text: access.address }}>
                      {access.address}
                    </Typography.Text>
                  ) : (
                    <span className="kicker">—</span>
                  )}
                </Space>
              )
            },
          },
          {
            title: t('accessGrants.columns.users'),
            key: 'users',
            render: (_, row) => (
              <Space size={[4, 4]} wrap>
                {(row.grant.allowed_user_ids ?? []).map((id) => (
                  <Tag key={id}>{names.get(id) ?? `#${id}`}</Tag>
                ))}
              </Space>
            ),
          },
          {
            title: t('accessGrants.columns.permissions'),
            key: 'permissions',
            render: (_, row) => (
              <Space size={[4, 4]} wrap>
                {(row.grant.permissions ?? []).map((permission, index) => (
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
                  render: (_: unknown, row: AccessGrantRow) => (
                    <>
                      <Button type="link" size="small" onClick={() => showEdit(row.index)}>
                        {t('common.edit')}
                      </Button>
                      <Popconfirm
                        title={t('accessGrants.deleteConfirm')}
                        okText={t('common.delete')}
                        cancelText={t('common.cancel')}
                        onConfirm={() => deleteAccessGrant(row.index)}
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
          <Button onClick={showAdd}>{t('accessGrants.add')}</Button>
          <Button type="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>
            {t('common.save')}
          </Button>
          <Button disabled={!dirty} onClick={() => void load()}>
            {t('common.reset')}
          </Button>
        </Space>
      )}
      <Modal
        title={editIndex === null ? t('accessGrants.add') : t('common.edit')}
        open={open}
        onOk={() => void applyAccessGrant()}
        onCancel={() => setOpen(false)}
        okText={t('accessGrants.apply')}
        cancelText={t('common.cancel')}
      >
        {ownerMissing && (
          <Alert
            type="warning"
            showIcon
            style={{ marginBottom: 12 }}
            message={t('accessGrants.ownerMissing')}
          />
        )}
        <Form form={form} layout="vertical" requiredMark={false}>
          <Form.Item
            label={t('accessGrants.name')}
            name="name"
            extra={t('accessGrants.nameExtra')}
            rules={[
              { required: true, whitespace: true, message: t('accessGrants.nameRequired') },
              { max: 64, message: t('accessGrants.nameTooLong') },
            ]}
          >
            <Input placeholder={t('accessGrants.namePlaceholder')} maxLength={64} />
          </Form.Item>
          <Form.Item
            label={t('accessGrants.site')}
            name="gateway_peer_id"
            extra={t('accessGrants.siteExtra')}
            rules={[{ required: true, message: t('accessGrants.siteRequired') }]}
          >
            <Select
              showSearch
              optionFilterProp="label"
              placeholder={t('accessGrants.sitePlaceholder')}
              options={siteChoices}
            />
          </Form.Item>
          <Form.Item
            label={t('accessGrants.realAddress')}
            name="real_ip"
            extra={t('accessGrants.realAddressExtra')}
            rules={[
              { required: true, message: t('accessGrants.realRequired') },
              {
                validator: async (_, value) => {
                  if (!value || normalizeHostInput(String(value))) return
                  throw new Error(t('accessGrants.invalidIp'))
                },
              },
            ]}
          >
            <Input placeholder="192.168.31.90" className="mono" />
          </Form.Item>
          <Form.Item
            label={t('accessGrants.allowedUsers')}
            name="allowed_user_ids"
            extra={t('accessGrants.allowedUsersExtra')}
            rules={[{ required: true, message: t('accessGrants.userRequired') }]}
          >
            <Select
              mode="multiple"
              optionFilterProp="label"
              placeholder={t('accessGrants.allowedUsersPlaceholder')}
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
                  throw new Error(t('accessGrants.permissionRequired'))
                },
              },
            ]}
          >
            {(fields, { add, remove }, { errors }) => (
              <>
                <div className="kicker" style={{ marginBottom: 6 }}>
                  {t('accessGrants.permissions')}
                </div>
                {fields.map(({ key, name, ...restField }) => (
                  <Space key={key} align="baseline" style={{ display: 'flex', marginBottom: 8 }}>
                    <Form.Item
                      {...restField}
                      name={[name, 'protocol']}
                      rules={[{ required: true, message: t('accessGrants.protocolRequired') }]}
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
                      <Input placeholder={t('accessGrants.portsPlaceholder')} className="mono" style={{ width: 190 }} />
                    </Form.Item>
                    {fields.length > 1 && (
                      <Button type="link" danger onClick={() => remove(name)}>
                        {t('common.delete')}
                      </Button>
                    )}
                  </Space>
                ))}
                <Button type="dashed" block onClick={() => add({ protocol: 'any', ports: 'any' })}>
                  {t('accessGrants.addPermission')}
                </Button>
                <Form.ErrorList errors={errors} />
              </>
            )}
          </Form.List>
          <Form.Item
            label={t('accessGrants.enabledLabel')}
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
