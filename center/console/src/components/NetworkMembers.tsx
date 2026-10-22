import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, Space, Table, Tag, message } from 'antd'
import { api, enc } from '../api'
import { apiErrorCode } from '../auth-utils'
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

const MEMBER_ERROR_TEXT: Record<string, string> = {
  user_not_found: '用户不存在或已被禁用',
  already_member: '该用户已是网络成员',
  member_limit_reached: '成员数量已达上限',
  forbidden: '仅网络所有者或系统管理员可管理成员',
  not_found: '网络不存在或无权访问',
}

function memberErrorMessage(err: unknown): string {
  return MEMBER_ERROR_TEXT[apiErrorCode(err)] || (err as Error)?.message || '操作失败'
}

function adderText(v: NetworkMember['added_by']): string {
  if (typeof v === 'string' && v.trim()) return v
  if (typeof v === 'number' && Number.isFinite(v)) return `#${v}`
  return '—'
}

export default function NetworkMembers({ network, writable, ownerUsername }: Props) {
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
      message.success(`已添加成员 ${v.username.trim()}`)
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
      message.success(`已移除成员 ${m.username}`)
      void load()
    } catch (e) {
      message.error(memberErrorMessage(e))
    }
  }

  return (
    <>
      <div className="kicker" style={{ marginBottom: 12 }}>
        所有者 {ownerUsername ? <b>{ownerUsername}</b> : '—'} 拥有写权限；成员为只读，可查看网关、
        路由、ACL、待上线节点、配置与令牌列表，但不能修改。
      </div>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}

      {writable && (
        <Form<Fields> form={form} layout="inline" onFinish={(v) => void add(v)} style={{ marginBottom: 16 }}>
          <Form.Item
            name="username"
            rules={[{ required: true, whitespace: true, message: '请输入已存在用户的用户名' }]}
          >
            <Input placeholder="已存在用户的用户名" style={{ width: 240 }} allowClear />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={adding}>
              添加成员
            </Button>
          </Form.Item>
          <span className="kicker">只能添加已注册且启用的用户；不发送邮件邀请。</span>
        </Form>
      )}

      <Table<NetworkMember>
        rowKey="user_id"
        size="small"
        pagination={false}
        loading={loading}
        dataSource={members}
        locale={{ emptyText: <div className="kicker">暂无只读成员</div> }}
        columns={[
          {
            title: '用户',
            dataIndex: 'username',
            render: (v: string, r) => (
              <Space size={6}>
                <span>{v}</span>
                <Tag className="mono">#{r.user_id}</Tag>
              </Space>
            ),
          },
          {
            title: '添加者',
            dataIndex: 'added_by',
            render: (v: NetworkMember['added_by']) => <span className="kicker">{adderText(v)}</span>,
          },
          {
            title: '添加时间',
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
                      title={`移除成员 ${r.username}？`}
                      okText="移除"
                      cancelText="取消"
                      onConfirm={() => void remove(r)}
                    >
                      <Button type="link" size="small" danger>
                        移除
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
