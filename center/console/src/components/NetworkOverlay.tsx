import { useCallback, useEffect, useMemo, useState } from 'react'
import { Alert, Button, Descriptions, Space, Table, Tag, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import { buildSiteRows } from '../multisite'
import type { SiteRow } from '../multisite'
import type { NetworkOverlay, OverlayClient } from '../types'
import { relTime, shortId } from '../utils'

interface Props {
  network: string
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

  const siteRows = useMemo<SiteRow[]>(
    () => (data ? buildSiteRows(data.gateways) : []),
    [data],
  )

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
          <Table<SiteRow>
            scroll={{ x: 1320 }}
            rowKey={(row) => row.gateway.peer_id}
            size="small"
            pagination={false}
            loading={loading}
            dataSource={siteRows}
            locale={{ emptyText: <div className="kicker">{t('networkDetail.overlay.gatewayEmpty')}</div> }}
            columns={[
              {
                title: t('networkDetail.overlay.region'),
                key: 'region',
                width: 130,
                render: (_, row) =>
                  row.gateway.region ? (
                    <Tag className="mono">{row.gateway.region}</Tag>
                  ) : (
                    <span className="kicker">—</span>
                  ),
              },
              {
                title: t('networkDetail.overlay.name'),
                key: 'name',
                width: 170,
                render: (_, row) => {
                  if (row.gateway.display_name) return <span>{row.gateway.display_name}</span>
                  // 未命名时用「区域 · 短 PeerID」作为可读回退。
                  const peer = shortId(row.gateway.peer_id, 12)
                  const region = row.gateway.region?.trim()
                  return (
                    <span className="kicker mono">{region ? `${region} · ${peer}` : peer}</span>
                  )
                },
              },
              {
                title: t('networkDetail.overlay.gatewayPeer'),
                key: 'gateway',
                width: 210,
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
                render: (_, row) =>
                  row.mappings.length === 0 ? (
                    <span className="kicker">—</span>
                  ) : (
                    <Space direction="vertical" size={2}>
                      {row.mappings.map(({ mapping }) => (
                        <Tag key={mapping.real_prefix} className="mono">
                          {mapping.real_prefix}
                        </Tag>
                      ))}
                    </Space>
                  ),
              },
              {
                title: t('networkDetail.overlay.virtualPrefix'),
                key: 'virtual',
                render: (_, row) =>
                  row.mappings.length === 0 ? (
                    <span className="kicker">—</span>
                  ) : (
                    <Space direction="vertical" size={2}>
                      {row.mappings.map(({ mapping }) => (
                        <Typography.Text
                          key={mapping.virtual_prefix}
                          className="mono"
                          copyable={{ text: mapping.virtual_prefix }}
                        >
                          {mapping.virtual_prefix}
                        </Typography.Text>
                      ))}
                    </Space>
                  ),
              },
              {
                title: t('networkDetail.overlay.mode'),
                key: 'mode',
                width: 190,
                render: (_, row) =>
                  row.mappings.length === 0 ? (
                    <span className="kicker">—</span>
                  ) : (
                    <Space direction="vertical" size={2}>
                      {row.mappings.map(({ mapping, mode }) => (
                        <Space key={mapping.real_prefix} size={4} wrap>
                          <Tag color={mode === 'virtual' ? 'orange' : 'blue'}>
                            {mode === 'virtual'
                              ? t('networkDetail.overlay.modeVirtual')
                              : t('networkDetail.overlay.modeReal')}
                          </Tag>
                          {mapping.conflict_group && (
                            <Tag
                              color="red"
                              className="mono"
                              title={t('networkDetail.overlay.conflictHint')}
                            >
                              {mapping.conflict_group}
                            </Tag>
                          )}
                        </Space>
                      ))}
                    </Space>
                  ),
              },
              {
                title: t('networkDetail.overlay.capabilities'),
                key: 'capabilities',
                width: 210,
                render: (_, row) =>
                  row.gateway.capabilities && row.gateway.capabilities.length > 0 ? (
                    <Space size={[4, 4]} wrap>
                      {row.gateway.capabilities.map((capability) => (
                        <Tag key={capability} className="mono">
                          {capability}
                        </Tag>
                      ))}
                    </Space>
                  ) : (
                    <span className="kicker">—</span>
                  ),
              },
              {
                title: t('networkDetail.overlay.relay'),
                key: 'relay',
                width: 250,
                render: (_, row) =>
                  row.gateway.relay_addrs && row.gateway.relay_addrs.length > 0 ? (
                    <Space direction="vertical" size={2} style={{ maxWidth: 240 }}>
                      {row.gateway.relay_addrs.map((addr) => (
                        <Typography.Text
                          key={addr}
                          className="mono"
                          ellipsis={{ tooltip: addr }}
                          style={{ maxWidth: 240, display: 'block' }}
                        >
                          {addr}
                        </Typography.Text>
                      ))}
                    </Space>
                  ) : (
                    <span className="kicker">—</span>
                  ),
              },
              {
                title: t('networkDetail.overlay.lastSeen'),
                key: 'seen',
                width: 120,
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
