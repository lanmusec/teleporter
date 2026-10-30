import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import PageHeader from '../components/PageHeader'
import { useAuth } from '../auth'
import { isSystemAdmin } from '../auth-utils'
import type { Healthz, Relay, RelayConfig } from '../types'
import { relTime, shortId } from '../utils'

interface ConfigFields {
  region: string
  max_reservations: number
  circuit_duration_sec: number
  circuit_data_bytes: number
}

export default function Relays() {
  const { t } = useTranslation()
  const { user } = useAuth()
  // The relay list is visible to every signed-in user; only system administrators can change the config.
  const canConfig = isSystemAdmin(user)
  const [relays, setRelays] = useState<Relay[]>([])
  const [err, setErr] = useState('')
  const [cfgOpen, setCfgOpen] = useState(false)
  const [cfg, setCfg] = useState<RelayConfig | null>(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [renameOpen, setRenameOpen] = useState(false)
  const [renamePeer, setRenamePeer] = useState('')
  const [renameValue, setRenameValue] = useState('')
  const [renameBusy, setRenameBusy] = useState(false)
  const [form] = Form.useForm<ConfigFields>()

  const [health, setHealth] = useState<Healthz | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [res, hz] = await Promise.all([
        api<{ relays: Relay[] }>('/v1/relays'),
        api<Healthz>('/v1/healthz').catch(() => null),
      ])
      setRelays(res.relays ?? [])
      setHealth(hz)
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


  const openRename = (relay: Relay) => {
    setRenamePeer(relay.peer_id)
    setRenameValue(relay.display_name ?? '')
    setRenameOpen(true)
  }

  const saveRename = async () => {
    if (!renamePeer) return
    setRenameBusy(true)
    try {
      await api(`/v1/relays/${enc(renamePeer)}/name`, {
        method: 'PUT',
        body: JSON.stringify({ display_name: renameValue }),
      })
      message.success(t('relays.nameSaved'))
      setRenameOpen(false)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setRenameBusy(false)
    }
  }

  const openConfig = async () => {
    try {
      const res = await api<{ config: RelayConfig }>('/v1/relays/config')
      setCfg(res.config)
      form.setFieldsValue(res.config)
      setCfgOpen(true)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const saveConfig = async () => {
    const v = await form.validateFields()
    setBusy(true)
    try {
      await api('/v1/relays/config', { method: 'PUT', body: JSON.stringify(v) })
      message.success(t('relays.saved'))
      setCfgOpen(false)
      void load()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        eyebrow={t('eyebrow.relays')}
        title={t('relays.title')}
        description={t('relays.description')}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card
        size="small"
        title={t('relays.cardTitle')}
        extra={
          canConfig ? (
            <Button size="small" onClick={() => void openConfig()}>
              {t('relays.configButton')}
            </Button>
          ) : undefined
        }
      >
        <Table<Relay>
          scroll={{ x: 760 }}
          rowKey="peer_id"
          size="small"
          pagination={false}
          loading={loading}
          dataSource={relays}
          locale={{ emptyText: <div className="kicker">{t('relays.empty')}</div> }}
          columns={[
            {
              title: t('relays.displayName'),
              dataIndex: 'display_name',
              width: 180,
              render: (v: string | undefined, relay: Relay) => {
                if (v) return <span>{v}</span>
                // Fall back to "region · short PeerID" as a readable label when unnamed.
                const peer = shortId(relay.peer_id, 12)
                const label = relay.region ? `${relay.region} · ${peer}` : peer
                return <span className="kicker mono">{label}</span>
              },
            },
            {
              title: 'PeerID',
              dataIndex: 'peer_id',
              render: (v: string) => (
                <Typography.Text
                  className="mono"
                  copyable={{ text: v, tooltips: [t('common.copy'), t('common.copied')] }}
                >
                  {shortId(v, 18)}
                </Typography.Text>
              ),
            },
            {
              title: t('relays.region'),
              dataIndex: 'region',
              render: (v: string) => v || <span className="kicker">{t('common.none')}</span>,
            },
            {
              title: t('relays.addrs'),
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
                  <span className="kicker">{t('common.none')}</span>
                ),
            },
            { title: t('relays.maxReservations'), dataIndex: 'max_reservations' },
            {
              title: t('relays.lastSeen'),
              dataIndex: 'last_seen',
              render: (v: string) => <span className="kicker">{relTime(v)}</span>,
            },
            ...(canConfig
              ? [
                  {
                    title: '',
                    key: 'ops',
                    align: 'right' as const,
                    render: (_: unknown, relay: Relay) => (
                      <Button type="link" size="small" onClick={() => openRename(relay)}>
                        {t('relays.rename')}
                      </Button>
                    ),
                  },
                ]
              : []),
          ]}
        />
      </Card>
      <div className="kicker" style={{ marginTop: 12 }}>
        {t('relays.footerSource')}
        {canConfig ? t('relays.footerAdmin') : t('relays.footerReadOnly')}
        {health && <span>{t('relays.footerVersion', { version: health.version })}</span>}
      </div>

      {canConfig && (
        <Drawer
        title={t('relays.drawerTitle')}
        width={460}
        open={cfgOpen}
        onClose={() => setCfgOpen(false)}
        footer={
          <div style={{ textAlign: 'right' }}>
            <Button onClick={() => setCfgOpen(false)} style={{ marginRight: 8 }}>
              {t('common.cancel')}
            </Button>
            <Button type="primary" loading={busy} onClick={() => void saveConfig()}>
              {t('common.save')}
            </Button>
          </div>
        }
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message={t('relays.alert')}
        />
        <Form form={form} layout="vertical" requiredMark={false} initialValues={cfg ?? undefined}>
          <Form.Item
            label={t('relays.regionLabel')}
            name="region"
            rules={[{ required: true, message: t('relays.required') }]}
          >
            <Input placeholder="sh-1" />
          </Form.Item>
          <Form.Item label={t('relays.maxReservationsLabel')} name="max_reservations" rules={[{ required: true }]}>
            <InputNumber min={1} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item
            label={t('relays.circuitDuration')}
            name="circuit_duration_sec"
            extra={t('relays.circuitHint')}
            rules={[
              { required: true },
              {
                validator: (_, value: number | undefined) => {
                  const bytes = form.getFieldValue('circuit_data_bytes') as number | undefined
                  if (value == null || bytes == null || (value === 0) === (bytes === 0)) {
                    return Promise.resolve()
                  }
                  return Promise.reject(new Error(t('relays.circuitPairInvalid')))
                },
              },
            ]}
          >
            <InputNumber min={0} precision={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item
            label={t('relays.circuitBytes')}
            name="circuit_data_bytes"
            rules={[
              { required: true },
              {
                validator: (_, value: number | undefined) => {
                  const duration = form.getFieldValue('circuit_duration_sec') as number | undefined
                  if (value == null || duration == null || (value === 0) === (duration === 0)) {
                    return Promise.resolve()
                  }
                  return Promise.reject(new Error(t('relays.circuitPairInvalid')))
                },
              },
            ]}
          >
            <InputNumber min={0} precision={0} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
        </Drawer>
      )}

      {canConfig && (
        <Modal
          title={t('relays.renameTitle', { peer: shortId(renamePeer, 12) })}
          open={renameOpen}
          onCancel={() => setRenameOpen(false)}
          onOk={() => void saveRename()}
          okText={t('common.save')}
          cancelText={t('common.cancel')}
          confirmLoading={renameBusy}
          destroyOnHidden
        >
          <div className="kicker" style={{ marginBottom: 6 }}>
            {t('relays.nameHint')}
          </div>
          <Input
            value={renameValue}
            onChange={(e) => setRenameValue(e.target.value)}
            maxLength={64}
            placeholder={t('relays.namePlaceholder')}
            onPressEnter={() => void saveRename()}
          />
        </Modal>
      )}
    </>
  )
}
