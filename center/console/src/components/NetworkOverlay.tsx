import { useCallback, useEffect, useMemo, useState } from 'react'
import { Alert, Button, Descriptions, Drawer, Space, Table, Tag, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import { buildSiteRows, siteOptionLabel } from '../multisite'
import type { SiteMapping, SiteRow } from '../multisite'
import type { NetworkOverlay, OverlayClient, Relay } from '../types'
import { fmtTime, relTime, shortId } from '../utils'

function relayPeerID(addr: string): string {
  const marker = '/p2p/'
  const at = addr.lastIndexOf(marker)
  if (at < 0) return ''
  const rest = addr.slice(at + marker.length)
  const slash = rest.indexOf('/')
  return slash < 0 ? rest : rest.slice(0, slash)
}

function relayLabel(addr: string, names: Record<string, string>): { label: string; named: boolean } {
  const peer = relayPeerID(addr)
  const name = peer ? names[peer] : ''
  return { label: name || shortId(peer || addr, 14), named: Boolean(name) }
}

interface Props {
  network: string
}

export default function NetworkOverlayView({ network }: Props) {
  const { t } = useTranslation()
  const [data, setData] = useState<NetworkOverlay | null>(null)
  const [relays, setRelays] = useState<Relay[]>([])
  const [detail, setDetail] = useState<SiteRow | null>(null)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [res, relayList] = await Promise.all([
        api<NetworkOverlay>(`/v1/networks/${enc(network)}/overlay`),
        api<{ relays: Relay[] }>('/v1/relays').catch(() => ({ relays: [] as Relay[] })),
      ])
      setData(res)
      setRelays(relayList.relays ?? [])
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
  const relayNameByPeer = useMemo(() => {
    const names: Record<string, string> = {}
    for (const relay of relays) {
      const name = relay.display_name?.trim()
      if (name) names[relay.peer_id] = name
    }
    return names
  }, [relays])
  const onlineUsers = useMemo(() => {
    const users = new Set<string | number>()
    for (const client of data?.clients ?? []) {
      users.add(client.user_id ?? client.username ?? client.device_id)
    }
    return users.size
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
                children: (
                  <span className="mono">
                    {t('networkDetail.overlay.clientsCount', {
                      devices: data.online_clients,
                      users: onlineUsers,
                    })}
                  </span>
                ),
              },
            ]}
          />

          <div className="kicker" style={{ marginBottom: 8 }}>
            {t('networkDetail.overlay.gatewayMappings')} · {t('networkDetail.overlay.gatewayHint')}
          </div>
          <Table<SiteRow>
            scroll={{ x: 980 }}
            rowKey={(row) => row.gateway.peer_id}
            size="small"
            pagination={false}
            loading={loading}
            dataSource={siteRows}
            locale={{ emptyText: <div className="kicker">{t('networkDetail.overlay.gatewayEmpty')}</div> }}
            columns={[
              {
                title: t('networkDetail.overlay.site'),
                key: 'site',
                width: 200,
                render: (_, row) => (
                  <div>
                    <div className={row.gateway.display_name ? undefined : 'mono'}>
                      {siteOptionLabel(row.gateway)}
                    </div>
                    {row.gateway.display_name && row.gateway.region && (
                      <span className="kicker">{row.gateway.region}</span>
                    )}
                  </div>
                ),
              },
              {
                title: t('networkDetail.overlay.mappings'),
                key: 'mappings',
                width: 380,
                render: (_, row) =>
                  row.mappings.length === 0 ? (
                    <span className="kicker">—</span>
                  ) : (
                    <Space direction="vertical" size={4} style={{ width: '100%' }}>
                      {row.mappings.map(({ mapping, mode }) => (
                        <div
                          key={mapping.real_prefix}
                          style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}
                        >
                          <span className="mono">{mapping.real_prefix}</span>
                          <span className="kicker">→</span>
                          <span className="mono">{mapping.virtual_prefix}</span>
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
                        </div>
                      ))}
                    </Space>
                  ),
              },
              {
                title: t('networkDetail.overlay.relay'),
                key: 'relay',
                width: 170,
                render: (_, row) =>
                  row.gateway.relay_addrs && row.gateway.relay_addrs.length > 0 ? (
                    <Space size={[4, 4]} wrap>
                      {row.gateway.relay_addrs.map((addr) => {
                        const { label, named } = relayLabel(addr, relayNameByPeer)
                        return (
                          <Tag key={addr} className={named ? undefined : 'mono'}>
                            {label}
                          </Tag>
                        )
                      })}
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
              {
                title: '',
                key: 'ops',
                width: 80,
                align: 'right' as const,
                render: (_, row) => (
                  <Button type="link" size="small" onClick={() => setDetail(row)}>
                    {t('networkDetail.overlay.details')}
                  </Button>
                ),
              },
            ]}
          />

          <div className="kicker" style={{ margin: '20px 0 8px' }}>
            {t('networkDetail.overlay.clients')} · {t('networkDetail.overlay.clientsHint')}
          </div>
          <Table<OverlayClient>
            scroll={{ x: 820 }}
            rowKey="device_id"
            size="small"
            pagination={false}
            loading={loading}
            dataSource={data.clients}
            locale={{ emptyText: <div className="kicker">{t('networkDetail.overlay.clientsEmpty')}</div> }}
            columns={[
              {
                title: t('networkDetail.overlay.user'),
                key: 'user',
                width: 140,
                render: (_, row) =>
                  row.username ? (
                    <span>{row.username}</span>
                  ) : row.user_id ? (
                    <span className="kicker">{t('common.userNumber', { id: row.user_id })}</span>
                  ) : (
                    <span className="kicker">—</span>
                  ),
              },
              {
                title: t('networkDetail.overlay.device'),
                key: 'device',
                width: 220,
                render: (_, row) => (
                  <div>
                    <div>
                      {row.device_name || <span className="mono">#{row.device_id}</span>}
                    </div>
                    <Typography.Text
                      className="kicker mono"
                      copyable={{
                        text: row.peer_id,
                        tooltips: [t('common.copy'), t('common.copied')],
                      }}
                    >
                      {shortId(row.peer_id, 14)}
                    </Typography.Text>
                  </div>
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

      <Drawer
        open={detail !== null}
        onClose={() => setDetail(null)}
        title={detail ? siteOptionLabel(detail.gateway) : t('networkDetail.overlay.siteDetails')}
        width={620}
        destroyOnHidden
      >
        {detail && (
          <>
            <Descriptions
              size="small"
              bordered
              column={1}
              items={[
                {
                  key: 'name',
                  label: t('networkDetail.overlay.name'),
                  children: siteOptionLabel(detail.gateway),
                },
                {
                  key: 'region',
                  label: t('networkDetail.overlay.region'),
                  children: detail.gateway.region || <span className="kicker">—</span>,
                },
                {
                  key: 'peer',
                  label: t('networkDetail.overlay.gatewayPeer'),
                  children: (
                    <Typography.Text className="mono" copyable={{ text: detail.gateway.peer_id }}>
                      {detail.gateway.peer_id}
                    </Typography.Text>
                  ),
                },
                {
                  key: 'forward',
                  label: t('networkDetail.overlay.forwardMode'),
                  children: detail.gateway.forward_mode || <span className="kicker">—</span>,
                },
                {
                  key: 'seen',
                  label: t('networkDetail.overlay.lastSeen'),
                  children: detail.gateway.last_seen ? (
                    fmtTime(detail.gateway.last_seen)
                  ) : (
                    <span className="kicker">—</span>
                  ),
                },
              ]}
            />

            <div className="kicker" style={{ margin: '20px 0 8px' }}>
              {t('networkDetail.overlay.mappings')}
            </div>
            {detail.mappings.length === 0 ? (
              <span className="kicker">—</span>
            ) : (
              <Table<SiteMapping>
                rowKey={(entry) => entry.mapping.real_prefix}
                size="small"
                pagination={false}
                dataSource={detail.mappings}
                columns={[
                  {
                    title: t('networkDetail.overlay.realPrefix'),
                    key: 'real',
                    width: 150,
                    render: (_, entry) => <span className="mono">{entry.mapping.real_prefix}</span>,
                  },
                  {
                    title: t('networkDetail.overlay.virtualPrefix'),
                    key: 'virtual',
                    width: 170,
                    render: (_, entry) => (
                      <Typography.Text className="mono" copyable={{ text: entry.mapping.virtual_prefix }}>
                        {entry.mapping.virtual_prefix}
                      </Typography.Text>
                    ),
                  },
                  {
                    title: t('networkDetail.overlay.mode'),
                    key: 'mode',
                    width: 80,
                    render: (_, entry) => (
                      <Tag color={entry.mode === 'virtual' ? 'orange' : 'blue'}>
                        {entry.mode === 'virtual'
                          ? t('networkDetail.overlay.modeVirtual')
                          : t('networkDetail.overlay.modeReal')}
                      </Tag>
                    ),
                  },
                  {
                    title: t('networkDetail.overlay.conflictGroup'),
                    key: 'conflict',
                    width: 110,
                    render: (_, entry) =>
                      entry.mapping.conflict_group ? (
                        <Tag color="red" className="mono">
                          {entry.mapping.conflict_group}
                        </Tag>
                      ) : (
                        <span className="kicker">—</span>
                      ),
                  },
                ]}
              />
            )}

            <div className="kicker" style={{ margin: '20px 0 8px' }}>
              {t('networkDetail.overlay.capabilities')}
            </div>
            {detail.gateway.capabilities && detail.gateway.capabilities.length > 0 ? (
              <Space size={[4, 4]} wrap>
                {detail.gateway.capabilities.map((capability) => (
                  <Tag key={capability} className="mono">
                    {capability}
                  </Tag>
                ))}
              </Space>
            ) : (
              <span className="kicker">—</span>
            )}

            <div className="kicker" style={{ margin: '20px 0 8px' }}>
              {t('networkDetail.overlay.relay')}
            </div>
            {detail.gateway.relay_addrs && detail.gateway.relay_addrs.length > 0 ? (
              <Space direction="vertical" size={6} style={{ width: '100%' }}>
                {detail.gateway.relay_addrs.map((addr) => {
                  const { label, named } = relayLabel(addr, relayNameByPeer)
                  return (
                    <div key={addr}>
                      <Tag className={named ? undefined : 'mono'}>{label}</Tag>
                      <Typography.Text className="mono" copyable={{ text: addr }} style={{ wordBreak: 'break-all' }}>
                        {addr}
                      </Typography.Text>
                    </div>
                  )
                })}
              </Space>
            ) : (
              <span className="kicker">—</span>
            )}
          </>
        )}
      </Drawer>
    </div>
  )
}
