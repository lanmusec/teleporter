import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Popconfirm, Table, Tag, Typography, message } from 'antd'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { useAuth } from '../auth'
import { canWriteNetwork, isSystemAdmin } from '../auth-utils'
import EnrollCommandModal from '../components/EnrollCommandModal'
import PageHeader from '../components/PageHeader'
import { translate } from '../i18n'
import type { Network, Token } from '../types'
import { fmtTime, relTime, shortId } from '../utils'

export default function Tokens() {
  const { t } = useTranslation()
  const { user } = useAuth()
  const [tokens, setTokens] = useState<Token[]>([])
  const [networks, setNetworks] = useState<Network[]>([])
  const [err, setErr] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [toks, nets] = await Promise.all([
        api<{ tokens: Token[] }>('/v1/tokens'),
        api<{ networks: Network[] }>('/v1/networks'),
      ])
      setTokens(toks.tokens ?? [])
      setNetworks(nets.networks ?? [])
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

  const writableNetworks = networks.filter(canWriteNetwork)
  const canCreate = writableNetworks.length > 0
  const noNetworks = networks.length === 0

  // 令牌只可按所属网络权限吊销；无法解析归属时仅系统管理员可尝试。
  const canRevoke = (r: Token): boolean => {
    if (!r.network) return isSystemAdmin(user)
    const net = networks.find((n) => n.id === r.network)
    return net ? canWriteNetwork(net) : isSystemAdmin(user)
  }

  const revoke = async (id: string) => {
    try {
      await api(`/v1/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' })
      message.success(t('tokens.revoked'))
      void load()
    } catch (e) {
      message.error((e as Error).message)
    }
  }

  return (
    <>
      <PageHeader
        eyebrow={t('eyebrow.tokens')}
        title={t('tokens.title')}
        description={t('tokens.description')}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      {!loading && !canCreate && (
        noNetworks ? (
          <Alert
            type="info"
            showIcon
            message={t('tokens.noNetworksTitle')}
            description={t('tokens.noNetworksDesc')}
            action={
              <Link to="/networks?create=1">
                <Button type="primary" size="small">
                  {t('networks.create')}
                </Button>
              </Link>
            }
            style={{ marginBottom: 16 }}
          />
        ) : (
          <Alert
            type="info"
            showIcon
            message={t('tokens.readOnlyTitle')}
            description={t('tokens.readOnlyDesc')}
            style={{ marginBottom: 16 }}
          />
        )
      )}
      <Card
        size="small"
        title={t('tokens.cardTitle')}
        extra={
          canCreate ? (
            <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
              {t('tokens.generate')}
            </Button>
          ) : undefined
        }
      >
        <Table<Token>
          scroll={{ x: 760 }}
          rowKey="id"
          size="small"
          pagination={false}
          loading={loading}
          dataSource={tokens}
          locale={{
            emptyText: (
              <div className="kicker">
                {noNetworks ? t('tokens.emptyNoNetworks') : t('tokens.emptyNoTokens')}
              </div>
            ),
          }}
          columns={[
            {
              title: t('common.id'),
              dataIndex: 'id',
              render: (v: string) => (
                <Typography.Text
                  className="mono"
                  copyable={{ text: v, tooltips: [t('common.copy'), t('common.copied')] }}
                >
                  {shortId(v, 12)}
                </Typography.Text>
              ),
            },
            {
              title: t('tokens.network'),
              dataIndex: 'network',
              render: (_: string | undefined, r: Token) =>
                r.network ? (
                  <Tag className="mono">{r.network}</Tag>
                ) : r.network_uid ? (
                  <span className="kicker">#{r.network_uid}</span>
                ) : (
                  <span className="kicker">{t('common.none')}</span>
                ),
            },
            {
              title: t('tokens.creator'),
              dataIndex: 'created_by_username',
              render: (_: string | undefined, r: Token) =>
                r.created_by_username ? (
                  <span>{r.created_by_username}</span>
                ) : r.created_by ? (
                  <span className="kicker">{translate('common.userNumber', { id: r.created_by })}</span>
                ) : (
                  <span className="kicker">{t('common.none')}</span>
                ),
            },
            {
              title: t('tokens.remaining'),
              dataIndex: 'uses_left',
              render: (v: number) => (v > 0 ? v : <Tag color="red">{t('tokens.exhausted')}</Tag>),
            },
            {
              title: t('tokens.usage'),
              dataIndex: 'used_by',
              render: (v: string[] | null) =>
                v && v.length ? (
                  <Typography.Text className="mono" ellipsis={{ tooltip: v.join('\n') }} style={{ maxWidth: 220 }}>
                    {t('tokens.peerCount', { count: v.length, peer: shortId(v[0], 14) })}
                    {v.length > 1 ? t('tokens.peerMore') : ''}
                  </Typography.Text>
                ) : (
                  <span className="kicker">{t('tokens.unused')}</span>
                ),
            },
            {
              title: t('tokens.expires'),
              dataIndex: 'expires_at',
              render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
            },
            {
              title: t('tokens.created'),
              dataIndex: 'created_at',
              render: (v: string) => <span className="kicker">{relTime(v)}</span>,
            },
            {
              title: '',
              key: 'ops',
              align: 'right',
              render: (_, r) =>
                canRevoke(r) ? (
                  <Popconfirm
                    title={t('tokens.revokeConfirm', { id: shortId(r.id, 12) })}
                    okText={t('common.revoke')}
                    cancelText={t('common.cancel')}
                    onConfirm={() => void revoke(r.id)}
                  >
                    <Button type="link" size="small" danger>
                      {t('common.revoke')}
                    </Button>
                  </Popconfirm>
                ) : null,
            },
          ]}
        />
      </Card>
      <div className="kicker" style={{ marginTop: 12 }}>
        {t('tokens.footerPrefix')}
        <code>enroll_token: "tp-enr-…"</code>
        {t('tokens.footerSuffix')}
        {t('tokens.footerMembers')}
      </div>

      {canCreate && (
        <EnrollCommandModal
          open={createOpen}
          onClose={() => setCreateOpen(false)}
          onCreated={() => void load()}
        />
      )}
    </>
  )
}
