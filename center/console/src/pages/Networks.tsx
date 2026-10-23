import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Alert, Button, Popconfirm, Table, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import { canWriteNetwork } from '../auth-utils'
import AccessTag from '../components/AccessTag'
import CreateNetworkModal from '../components/CreateNetworkModal'
import PageHeader from '../components/PageHeader'
import type { Network } from '../types'
import { fmtTime } from '../utils'

function ownerText(n: Network): string {
  if (n.owner_username) return n.owner_username
  if (n.owner_user_id) return `#${n.owner_user_id}`
  return '—'
}

export default function Networks() {
  const { t } = useTranslation()
  const [networks, setNetworks] = useState<Network[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [searchParams, setSearchParams] = useSearchParams()
  const [createOpen, setCreateOpen] = useState(() => searchParams.get('create') === '1')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ networks: Network[] }>('/v1/networks')
      setNetworks(res.networks ?? [])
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

  const closeCreate = () => {
    setCreateOpen(false)
    if (searchParams.has('create')) {
      const next = new URLSearchParams(searchParams)
      next.delete('create')
      setSearchParams(next, { replace: true })
    }
  }

  const del = async (id: string) => {
    try {
      await api(`/v1/networks/${enc(id)}`, { method: 'DELETE' })
      message.success(t('networks.deleted', { id }))
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow={t('eyebrow.networks')}
        title={t('networks.title')}
        description={t('networks.description')}
        actions={
          <Button type="primary" onClick={() => setCreateOpen(true)}>
            {t('networks.create')}
          </Button>
        }
      />

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}

      <section className="panel">
        <div className="panel-head">
          <div>
            <h2 className="panel-title">{t('networks.listTitle')}</h2>
            <p className="panel-note">{t('networks.listNote')}</p>
          </div>
        </div>
        <div className="panel-body panel-body--flush">
          <Table<Network>
            scroll={{ x: 760 }}
            rowKey="id"
            size="small"
            pagination={false}
            loading={loading}
            dataSource={networks}
            locale={{
              emptyText: (
                <div className="empty-state">
                  <strong>{t('networks.emptyTitle')}</strong>
                  <span>{t('networks.emptyDesc')}</span>
                  <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
                    {t('networks.create')}
                  </Button>
                </div>
              ),
            }}
            columns={[
              {
                title: t('common.id'),
                dataIndex: 'id',
                render: (v: string) => <span className="mono">{v}</span>,
              },
              { title: t('common.name'), dataIndex: 'name' },
              {
                title: t('common.owner'),
                key: 'owner',
                render: (_, r) => <span className="kicker">{ownerText(r)}</span>,
              },
              {
                title: t('common.myAccess'),
                key: 'access',
                render: (_, r) => <AccessTag access={r.access} />,
              },
              {
                title: t('common.gateways'),
                dataIndex: 'nodes',
                render: (v: number) => <span className="mono">{v}</span>,
              },
              {
                title: t('common.createdAt'),
                dataIndex: 'created_at',
                render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
              },
              {
                title: '',
                key: 'ops',
                align: 'right',
                render: (_, r) => (
                  <>
                    <Link to={`/networks/${enc(r.id)}`}>{t('common.view')}</Link>
                    {canWriteNetwork(r) && (
                      <Popconfirm
                        title={t('networks.deleteConfirmTitle', { id: r.id })}
                        description={t('networks.deleteConfirmDesc')}
                        okText={t('common.delete')}
                        cancelText={t('common.cancel')}
                        onConfirm={() => void del(r.id)}
                      >
                        <Button type="link" size="small" danger style={{ marginLeft: 8 }}>
                          {t('common.delete')}
                        </Button>
                      </Popconfirm>
                    )}
                  </>
                ),
              },
            ]}
          />
        </div>
      </section>

      <CreateNetworkModal
        open={createOpen}
        onClose={closeCreate}
        onCreated={() => void load()}
      />
    </div>
  )
}
