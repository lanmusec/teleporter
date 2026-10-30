import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Popconfirm, Space, Table, Tag, Typography, message } from 'antd'
import { ArrowLeftOutlined, ReloadOutlined } from '@ant-design/icons'
import { useNavigate, useParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import PageHeader from '../components/PageHeader'
import type { AdminUser, ClientDevice } from '../types'
import { userDevicePath, userDevicesPath } from '../user-devices'
import { relTime, shortId } from '../utils'

export default function UserDetail() {
  const { t } = useTranslation()
  const nav = useNavigate()
  const { id } = useParams()
  const userID = Number(id)
  const valid = Number.isInteger(userID) && userID > 0
  const [target, setTarget] = useState<AdminUser | null>(null)
  const [devices, setDevices] = useState<ClientDevice[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [notFound, setNotFound] = useState(!valid)

  const loadUser = useCallback(async () => {
    if (!valid) return
    try {
      const res = await api<{ users: AdminUser[] }>('/v1/users')
      const found = (res.users ?? []).find((u) => u.id === userID) ?? null
      setTarget(found)
      setNotFound(found === null)
    } catch (e) {
      setErr((e as Error).message)
    }
  }, [userID, valid])

  const loadDevices = useCallback(async (initial = false) => {
    if (!valid) return
    if (initial) setLoading(true)
    else setRefreshing(true)
    try {
      const res = await api<{ devices: ClientDevice[] }>(userDevicesPath(userID))
      setDevices(res.devices ?? [])
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
      setRefreshing(false)
    }
  }, [userID, valid])

  useEffect(() => {
    void loadUser()
  }, [loadUser])

  useEffect(() => {
    if (!valid) {
      setLoading(false)
      return
    }
    void loadDevices(true)
    const timer = window.setInterval(() => void loadDevices(false), 10_000)
    return () => window.clearInterval(timer)
  }, [loadDevices, valid])

  const revoke = async (d: ClientDevice) => {
    try {
      const res = await api<{ epoch: number }>(userDevicePath(userID, d.id), { method: 'DELETE' })
      message.success(t('userDetail.revokedMessage', { id: d.id, epoch: res.epoch }))
      void loadDevices(false)
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  const refresh = () => {
    void loadUser()
    void loadDevices(false)
  }

  if (notFound) {
    return (
      <>
        <PageHeader eyebrow={t('userDetail.eyebrow')} title={t('userDetail.userNotFound')} />
        <Button icon={<ArrowLeftOutlined />} onClick={() => nav('/users')}>
          {t('userDetail.back')}
        </Button>
      </>
    )
  }

  return (
    <>
      <PageHeader
        eyebrow={t('userDetail.eyebrow')}
        title={target?.username ?? t('common.userNumber', { id: userID })}
        description={t('userDetail.description')}
        actions={
          <Space>
            <Button size="small" icon={<ArrowLeftOutlined />} onClick={() => nav('/users')}>
              {t('userDetail.back')}
            </Button>
            <Button
              size="small"
              icon={<ReloadOutlined />}
              loading={refreshing || loading}
              onClick={refresh}
            >
              {t('common.refresh')}
            </Button>
          </Space>
        }
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Table<ClientDevice>
        scroll={{ x: 860 }}
        rowKey="id"
        size="small"
        loading={loading}
        pagination={false}
        dataSource={devices}
        locale={{ emptyText: <div className="kicker">{t('userDetail.empty')}</div> }}
        columns={[
          {
            title: t('userDetail.device'),
            key: 'device',
            render: (_, d) => (
              <>
                <div>{d.name || <span className="kicker">{t('common.unnamed')}</span>}</div>
                <span className="kicker">{d.platform || t('common.none')}</span>
              </>
            ),
          },
          {
            title: t('userDetail.peerId'),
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
            title: t('userDetail.status'),
            dataIndex: 'status',
            width: 110,
            render: (v: ClientDevice['status']) =>
              v === 'active' ? (
                <Tag color="green">{t('userDetail.active')}</Tag>
              ) : (
                <Tag color="red">{t('userDetail.revoked')}</Tag>
              ),
          },
          {
            title: t('userDetail.online'),
            key: 'online',
            width: 100,
            render: (_, d) =>
              d.online ? (
                <Tag color="blue">{t('userDetail.online')}</Tag>
              ) : (
                <Tag>{t('userDetail.offline')}</Tag>
              ),
          },
          {
            title: t('userDetail.lastSeen'),
            dataIndex: 'last_seen_at',
            render: (v: string) => <span className="kicker">{relTime(v)}</span>,
          },
          {
            title: '',
            key: 'ops',
            align: 'right',
            width: 100,
            render: (_, d) =>
              d.status === 'active' ? (
                <Popconfirm
                  title={t('userDetail.revokeConfirm', { name: d.name || `#${d.id}` })}
                  okText={t('common.revoke')}
                  cancelText={t('common.cancel')}
                  styles={{ root: { maxWidth: 320 } }}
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
