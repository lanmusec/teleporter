import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, Space, Table, Tag, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import { apiErrorCode } from '../auth-utils'
import { translate } from '../i18n'
import type { NetworkMember } from '../types'
import { fmtTime } from '../utils'

interface Props {
  network: string
  writable: boolean
  ownerUsername?: string
}

interface Fields {
  username: string
}

const MEMBER_ERROR_KEYS: Record<string, string> = {
  user_not_found: 'members.errors.userNotFound',
  user_disabled: 'errors.userDisabled',
  already_member: 'members.errors.alreadyMember',
  member_limit_reached: 'members.errors.limitReached',
  forbidden: 'members.errors.forbidden',
  not_found: 'members.errors.networkNotFound',
}

function memberErrorMessage(err: unknown): string {
  const key = MEMBER_ERROR_KEYS[apiErrorCode(err)]
  if (key) return translate(key)
  return (err as Error)?.message || translate('members.errors.operationFailed')
}

function adderText(v: NetworkMember['added_by']): string {
  if (typeof v === 'string' && v.trim()) return v
  if (typeof v === 'number' && Number.isFinite(v)) return `#${v}`
  return '—'
}

export default function NetworkMembers({ network, writable, ownerUsername }: Props) {
  const { t } = useTranslation()
  const [members, setMembers] = useState<NetworkMember[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [adding, setAdding] = useState(false)
  const [form] = Form.useForm<Fields>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ members: NetworkMember[] }>(
        `/v1/networks/${enc(network)}/members`,
      )
      setMembers(res.members ?? [])
      setErr('')
    } catch (e) {
      setErr(memberErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [network])

  useEffect(() => {
    void load()
  }, [load])

  const add = async (v: Fields) => {
    setAdding(true)
    setErr('')
    try {
      await api(`/v1/networks/${enc(network)}/members`, {
        method: 'POST',
        body: JSON.stringify({ username: v.username.trim() }),
      })
      message.success(t('members.addSuccess', { username: v.username.trim() }))
      form.resetFields()
      void load()
    } catch (e) {
      setErr(memberErrorMessage(e))
    } finally {
      setAdding(false)
    }
  }

  const remove = async (m: NetworkMember) => {
    try {
      await api(`/v1/networks/${enc(network)}/members/${m.user_id}`, { method: 'DELETE' })
      message.success(t('members.removeSuccess', { username: m.username }))
      void load()
    } catch (e) {
      message.error(memberErrorMessage(e))
    }
  }

  return (
    <>
      <div className="kicker" style={{ marginBottom: 12 }}>
        {t('members.ownerPrefix')}{' '}
        {ownerUsername ? <b>{ownerUsername}</b> : t('common.none')} {t('members.ownerSuffix')}
      </div>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}

      {writable && (
        <Form<Fields> form={form} layout="inline" onFinish={(v) => void add(v)} style={{ marginBottom: 16 }}>
          <Form.Item
            name="username"
            rules={[{ required: true, whitespace: true, message: t('members.usernameRequired') }]}
          >
            <Input placeholder={t('members.usernamePlaceholder')} style={{ width: 240 }} allowClear />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={adding}>
              {t('members.add')}
            </Button>
          </Form.Item>
          <span className="kicker">{t('members.hint')}</span>
        </Form>
      )}

      <Table<NetworkMember>
        rowKey="user_id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={members}
        locale={{ emptyText: <div className="kicker">{t('members.empty')}</div> }}
        columns={[
          {
            title: t('members.user'),
            dataIndex: 'username',
            render: (v: string, r) => (
              <Space size={6}>
                <span>{v}</span>
                <Tag className="mono">#{r.user_id}</Tag>
              </Space>
            ),
          },
          {
            title: t('members.addedBy'),
            dataIndex: 'added_by',
            render: (v: NetworkMember['added_by']) => <span className="kicker">{adderText(v)}</span>,
          },
          {
            title: t('members.addedAt'),
            dataIndex: 'added_at',
            render: (v: string) => <span className="kicker">{fmtTime(v)}</span>,
          },
          ...(writable
            ? [
                {
                  title: '',
                  key: 'ops',
                  align: 'right' as const,
                  render: (_: unknown, r: NetworkMember) => (
                    <Popconfirm
                      title={t('members.removeConfirm', { username: r.username })}
                      okText={t('members.remove')}
                      cancelText={t('common.cancel')}
                      onConfirm={() => void remove(r)}
                    >
                      <Button type="link" size="small" danger>
                        {t('members.remove')}
                      </Button>
                    </Popconfirm>
                  ),
                },
              ]
            : []),
        ]}
      />
    </>
  )
}
