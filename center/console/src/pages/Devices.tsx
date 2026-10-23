import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Popconfirm, Table, Tag, Typography, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import PageHeader from '../components/PageHeader'
import { translate } from '../i18n'
import type { ClientDevice } from '../types'
import { relTime, shortId } from '../utils'

export default function Devices() {
  const { t } = useTranslation()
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
      message.success(t('devices.revokedMessage', { id: d.id, epoch: res.epoch }))
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <>
      <PageHeader
        eyebrow={t('eyebrow.devices')}
        title={t('devices.title')}
        description={t('devices.description')}
        actions={
          <Button size="small" onClick={() => void load()} loading={loading}>
            {t('common.refresh')}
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
        locale={{ emptyText: <div className="kicker">{t('devices.empty')}</div> }}
        columns={[
          { title: '#', dataIndex: 'id', width: 70, render: (v: number) => <span className="mono">{v}</span> },
          {
            title: t('devices.device'),
            key: 'device',
            render: (_, d) => (
              <>
                <div>{d.name || <span className="kicker">{t('devices.unnamed')}</span>}</div>
                <span className="kicker">{d.platform || t('common.none')}</span>
              </>
            ),
          },
          {
            title: t('devices.user'),
            dataIndex: 'username',
            render: (v: string | undefined, d) =>
              v || translate('common.userNumber', { id: d.user_id }),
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
            title: t('devices.status'),
            dataIndex: 'status',
            width: 100,
            render: (v: string) =>
              v === 'active' ? <Tag color="green">{t('devices.active')}</Tag> : <Tag color="red">{t('devices.revoked')}</Tag>,
          },
          {
            title: t('devices.seen'),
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
                  title={t('devices.revokeConfirm', { name: d.name || `#${d.id}` })}
                  okText={t('common.revoke')}
                  cancelText={t('common.cancel')}
                  onConfirm={() => void revoke(d)}
                >
                  <Button type="link" size="small" danger>
                    {t('common.revoke')}
                  </Button>
                </Popconfirm>
              ) : (
                <span className="kicker">{t('common.none')}</span>
              ),
          },
        ]}
      />
    </>
  )
}
