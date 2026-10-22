import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Drawer,
  Form,
  Input,
  InputNumber,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { api } from '../api'
import { useAuth } from '../auth'
import { canAdmin } from '../auth-utils'
import type { Healthz, Relay, RelayConfig } from '../types'
import { relTime, shortId } from '../utils'

interface ConfigFields {
  region: string
  max_reservations: number
  circuit_duration_sec: number
  circuit_data_bytes: number
}

export default function Relays() {
  const { methods, activeTeam } = useAuth()
  // saas 下中继配置以部署配置为唯一权威（API 404），仅 private 管理员可改。
  const canConfig = methods?.deployment_mode === 'private' && canAdmin(activeTeam?.role)
  const [relays, setRelays] = useState<Relay[]>([])
  const [err, setErr] = useState('')
  const [cfgOpen, setCfgOpen] = useState(false)
  const [cfg, setCfg] = useState<RelayConfig | null>(null)
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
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
      message.success('中继配置已保存：region 随下次登记生效；配额变更需重启 trelay')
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
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        中继
      </Typography.Title>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Card
        size="small"
        title="中继节点"
        extra={
          canConfig ? (
            <Button size="small" onClick={() => void openConfig()}>
              中继配置
            </Button>
          ) : undefined
        }
      >
        <Table<Relay>
          rowKey="peer_id"
          size="small"
          pagination={false}
          loading={loading}
          dataSource={relays}
          locale={{ emptyText: <div className="kicker">暂无中继登记</div> }}
          columns={[
            {
              title: 'PeerID',
              dataIndex: 'peer_id',
              render: (v: string) => (
                <Typography.Text className="mono" copyable={{ text: v, tooltips: ['复制', '已复制'] }}>
                  {shortId(v, 18)}
                </Typography.Text>
              ),
            },
            {
              title: '区域',
              dataIndex: 'region',
              render: (v: string) => v || <span className="kicker">—</span>,
            },
            {
              title: '地址',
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
                  <span className="kicker">—</span>
                ),
            },
            { title: '最大预留', dataIndex: 'max_reservations' },
            {
              title: '最近登记',
              dataIndex: 'last_seen',
              render: (v: string) => <span className="kicker">{relTime(v)}</span>,
            },
          ]}
        />
      </Card>
      <div className="kicker" style={{ marginTop: 12 }}>
        来源 GET /v1/relays（登记即续期，超租约自动摘除）。
        {methods?.deployment_mode === 'saas'
          ? ' region 与配额由部署配置（relay_config）下发，控制台只读。'
          : canConfig
            ? ' region 与配额由中心下发（中继配置），trelay 登记仅上报可达地址。'
            : ' 中继配置仅管理员可修改。'}
        {health && <span> 控制面版本 {health.version}</span>}
      </div>

      {canConfig && (
        <Drawer
        title="中继配置（全局）"
        width={460}
        open={cfgOpen}
        onClose={() => setCfgOpen(false)}
        footer={
          <div style={{ textAlign: 'right' }}>
            <Button onClick={() => setCfgOpen(false)} style={{ marginRight: 8 }}>
              取消
            </Button>
            <Button type="primary" loading={busy} onClick={() => void saveConfig()}>
              保存
            </Button>
          </div>
        }
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="region 变更随下次登记生效（发现侧即读中心值）；预留/电路配额变更需重启 trelay 生效。"
        />
        <Form form={form} layout="vertical" requiredMark={false} initialValues={cfg ?? undefined}>
          <Form.Item label="区域（region）" name="region" rules={[{ required: true, message: '必填' }]}>
            <Input placeholder="sh-1" />
          </Form.Item>
          <Form.Item label="最大预留数（max_reservations）" name="max_reservations" rules={[{ required: true }]}>
            <InputNumber min={1} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item label="单电路时长上限（秒）" name="circuit_duration_sec" rules={[{ required: true }]}>
            <InputNumber min={1} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item label="单电路数据上限（字节/方向）" name="circuit_data_bytes" rules={[{ required: true }]}>
            <InputNumber min={1} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
        </Drawer>
      )}
    </>
  )
}
