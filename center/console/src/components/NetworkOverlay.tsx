import { useCallback, useEffect, useMemo, useState } from 'react'
import { Alert, Button, Descriptions, Table, Tag, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import type { NetworkOverlay, OverlayClient, OverlayGateway, OverlayMapping } from '../types'
import { relTime, shortId } from '../utils'

interface Props {
  network: string
}

interface MappingRow {
  gateway: OverlayGateway
  mapping?: OverlayMapping
}

export default function NetworkOverlayView({ network }: Props) {
  const { t } = useTranslation()
  const [data, setData] = useState<NetworkOverlay | null>(null)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<NetworkOverlay>(`/v1/networks/${enc(network)}/overlay`)
      setData(res)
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

  const mappingRows = useMemo<MappingRow[]>(() => {
    if (!data) return []
    const rows: MappingRow[] = []
    for (const gateway of data.gateways) {
      if (gateway.mappings.length === 0) {
        rows.push({ gateway })
        continue
      }
      for (const mapping of gateway.mappings) rows.push({ gateway, mapping })
    }
    return rows
  }, [data])

  return (
    <div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          marginBottom: 12,
        }}
      >
        <span className="kicker">{t('networkDetail.overlay.hint')}</span>
        <Button size="small" loading={loading} onClick={() => void load()}>
          {t('common.refresh')}
        </Button>
      </div>

      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}

      {data && (
        <>
          <Descriptions
            size="small"
            bordered
            column={3}
            style={{ marginBottom: 20 }}
            items={[
              {
                key: 'uid',
                label: t('networkDetail.overlay.networkUid'),
                children: <span className="mono">{data.network_uid}</span>,
              },
              {
                key: 'revision',
                label: t('networkDetail.overlay.revision'),
                children: <span className="mono">{data.revision}</span>,
              },
              {
                key: 'clients',
                label: t('networkDetail.overlay.onlineClients'),
                children: <span className="mono">{data.online_clients}</span>,
              },
            ]}
          />

          <div className="kicker" style={{ marginBottom: 8 }}>
            {t('networkDetail.overlay.gatewayMappings')} · {t('networkDetail.overlay.gatewayHint')}
          </div>
          <Table<MappingRow>
            scroll={{ x: 860 }}
            rowKey={(row) => `${row.gateway.peer_id}:${row.mapping?.real_prefix ?? 'none'}`}
            size="small"
            pagination={false}
            loading={loading}
            dataSource={mappingRows}
            locale={{ emptyText: <div className="kicker">{t('networkDetail.overlay.gatewayEmpty')}</div> }}
            columns={[
              {
                title: t('networkDetail.overlay.gatewayPeer'),
                key: 'gateway',
                render: (_, row) => (
                  <Typography.Text
                    className="mono"
                    copyable={{ text: row.gateway.peer_id }}
                  >
                    {shortId(row.gateway.peer_id, 18)}
                  </Typography.Text>
                ),
              },
              {
                title: t('networkDetail.overlay.realPrefix'),
                key: 'real',
                render: (_, row) => (
                  <span className="mono">{row.mapping?.real_prefix ?? '—'}</span>
                ),
              },
              {
                title: t('networkDetail.overlay.virtualPrefix'),
                key: 'virtual',
                render: (_, row) =>
                  row.mapping?.virtual_prefix ? (
                    <Typography.Text
                      className="mono"
                      copyable={{ text: row.mapping.virtual_prefix }}
                    >
                      {row.mapping.virtual_prefix}
                    </Typography.Text>
                  ) : (
                    <span className="kicker">—</span>
                  ),
              },
              {
                title: t('networkDetail.overlay.region'),
                key: 'region',
                render: (_, row) =>
                  row.gateway.region ? <Tag className="mono">{row.gateway.region}</Tag> : <span className="kicker">—</span>,
              },
              {
                title: t('networkDetail.overlay.lastSeen'),
                key: 'seen',
                render: (_, row) => (
                  <span className="kicker">{row.gateway.last_seen ? relTime(row.gateway.last_seen) : '—'}</span>
                ),
              },
            ]}
          />

          <div className="kicker" style={{ margin: '20px 0 8px' }}>
            {t('networkDetail.overlay.clients')} · {t('networkDetail.overlay.clientsHint')}
          </div>
          <Table<OverlayClient>
            scroll={{ x: 860 }}
            rowKey="device_id"
            size="small"
            pagination={false}
            loading={loading}
            dataSource={data.clients}
            locale={{ emptyText: <div className="kicker">{t('networkDetail.overlay.clientsEmpty')}</div> }}
            columns={[
              {
                title: t('networkDetail.overlay.device'),
                dataIndex: 'device_id',
                render: (v: number) => <span className="mono">#{v}</span>,
              },
              {
                title: t('networkDetail.overlay.peerId'),
                dataIndex: 'peer_id',
                render: (v: string) => (
                  <Typography.Text className="mono" copyable={{ text: v }}>
                    {shortId(v, 18)}
                  </Typography.Text>
                ),
              },
              {
                title: t('networkDetail.overlay.virtualIp'),
                dataIndex: 'virtual_ip',
                render: (v: string) => (
                  <Typography.Text className="mono" copyable={{ text: v }}>
                    {v}
                  </Typography.Text>
                ),
              },
              {
                title: t('networkDetail.overlay.platformVersion'),
                key: 'platform',
                render: (_, row) => (
                  <span className="kicker">
                    {row.platform || '—'} · {row.app_version || '—'}
                  </span>
                ),
              },
              {
                title: t('networkDetail.overlay.lastSeen'),
                key: 'seen',
                render: (_, row) => (
                  <span className="kicker">{row.last_seen ? relTime(row.last_seen) : '—'}</span>
                ),
              },
            ]}
          />
        </>
      )}
    </div>
  )
}
