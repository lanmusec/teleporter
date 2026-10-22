import { useEffect, useState } from 'react'
import { Alert, Button, Descriptions, Drawer, Form, InputNumber, Select, Space, Spin, Tag, Typography, message } from 'antd'
import { api, enc } from '../api'
import type { GwNode, NodeConfig, NodeConfigOverride } from '../types'
import { shortId } from '../utils'

interface Props {
  network: string
  node: GwNode | null
  open: boolean
  onClose: () => void
  onSaved: () => void
}

interface Fields {
  egress_cidrs?: string[]
  renew_interval_sec?: number | null
  proxy_max_streams?: number | null
  proxy_idle_timeout_sec?: number | null
  proxy_udp_enabled?: 'inherit' | 'on' | 'off'
}

const TRI_OPTIONS = [
  { value: 'inherit', label: '继承' },
  { value: 'on', label: '开启' },
  { value: 'off', label: '关闭' },
]

function tri(v: boolean | undefined): 'inherit' | 'on' | 'off' {
  if (v === undefined) return 'inherit'
  return v ? 'on' : 'off'
}

export default function NodeConfigDrawer({ network, node, open, onClose, onSaved }: Props) {
  const [form] = Form.useForm<Fields>()
  const [effective, setEffective] = useState<NodeConfig | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!open || !node) return
    setErr('')
    setEffective(null)
    setLoading(true)
    api<{ effective: NodeConfig; override: NodeConfigOverride | null }>(
      `/v1/networks/${enc(network)}/nodes/${enc(node.peer_id)}/config`,
    )
      .then((res) => {
        setEffective(res.effective)
        const ov = res.override ?? {}
        form.setFieldsValue({
          egress_cidrs: ov.egress_cidrs ?? [],
          renew_interval_sec: ov.renew_interval_sec ?? null,
          proxy_max_streams: ov.proxy_max_streams ?? null,
          proxy_idle_timeout_sec: ov.proxy_idle_timeout_sec ?? null,
          proxy_udp_enabled: tri(ov.proxy_udp_enabled),
        })
      })
      .catch((e) => setErr((e as Error).message))
      .finally(() => setLoading(false))
  }, [open, node, network, form])

  const save = async () => {
    if (!node) return
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      const ov: NodeConfigOverride = {}
      if (v.egress_cidrs && v.egress_cidrs.length) ov.egress_cidrs = v.egress_cidrs
      if (v.renew_interval_sec != null) ov.renew_interval_sec = v.renew_interval_sec
      if (v.proxy_max_streams != null) ov.proxy_max_streams = v.proxy_max_streams
      if (v.proxy_idle_timeout_sec != null) ov.proxy_idle_timeout_sec = v.proxy_idle_timeout_sec
      if (v.proxy_udp_enabled && v.proxy_udp_enabled !== 'inherit') ov.proxy_udp_enabled = v.proxy_udp_enabled === 'on'
      await api(`/v1/networks/${enc(network)}/nodes/${enc(node.peer_id)}/config`, {
        method: 'PUT',
        body: JSON.stringify(ov),
      })
      message.success('节点覆盖已保存，随下次同步生效')
      onSaved()
      onClose()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const applied = node?.applied_config_revision ?? 0
  const current = node?.config_revision ?? 0
  const revTag =
    node == null ? null : node.restart_pending ? (
      <Tag color="orange">待重启</Tag>
    ) : applied === 0 ? (
      <Tag>未上报</Tag>
    ) : applied < current ? (
      <Tag color="gold">待应用</Tag>
    ) : (
      <Tag color="green">最新</Tag>
    )

  return (
    <Drawer
      title={`节点配置 · ${shortId(node?.peer_id ?? '', 16)}`}
      width={560}
      open={open}
      onClose={onClose}
      footer={
        <Space style={{ float: 'right' }}>
          <Button onClick={onClose}>取消</Button>
          <Button type="primary" loading={busy} onClick={() => void save()}>
            保存覆盖
          </Button>
        </Space>
      }
    >
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Spin spinning={loading} tip="加载中…">
      <Descriptions
        column={1}
        size="small"
        bordered
        style={{ marginBottom: 18 }}
        items={[
          { key: 'net', label: '归属组网', children: <span className="mono">{network}</span> },
          {
            key: 'rev',
            label: '配置版本',
            children: (
              <>
                <span className="kicker">
                  中心 {current} · 节点已应用 {applied === 0 ? '—' : applied}
                </span>{' '}
                {revTag}
              </>
            ),
          },
          {
            key: 'egress',
            label: '生效出口 CIDR',
            children: effective?.egress_cidrs?.length ? (
              effective.egress_cidrs.map((s) => (
                <Tag key={s} className="mono">
                  {s}
                </Tag>
              ))
            ) : (
              <span className="kicker">—</span>
            ),
          },
          { key: 'renew', label: '续约间隔', children: `${effective?.renew_interval_sec ?? '—'} 秒` },
          { key: 'streams', label: '最大并发流', children: effective?.proxy_max_streams ?? '—' },
          { key: 'idle', label: '空闲超时', children: `${effective?.proxy_idle_timeout_sec ?? '—'} 秒` },
          { key: 'udp', label: 'UDP ASSOCIATE', children: effective?.proxy_udp_enabled ? '启用' : '关闭' },
        ]}
      />
      <Typography.Title level={5} style={{ marginTop: 0 }}>
        节点覆盖（留空/继承 = 沿用网络默认）
      </Typography.Title>
      <Form form={form} layout="vertical" requiredMark={false}>
        <Form.Item
          label="出口 CIDR 覆盖"
          name="egress_cidrs"
          extra="非空时以覆盖值为准；网关仅允许访问该范围内的目标"
        >
          <Select
            mode="tags"
            open={false}
            suffixIcon={null}
            placeholder="留空 = 继承"
            tokenSeparators={[',', ' ']}
          />
        </Form.Item>
        <Form.Item label="续约间隔（秒，1–3600）" name="renew_interval_sec">
          <InputNumber min={1} max={3600} style={{ width: '100%' }} placeholder={`继承 ${effective?.renew_interval_sec ?? ''}`} />
        </Form.Item>
        <Form.Item label="最大并发流（1–65535）" name="proxy_max_streams">
          <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder={`继承 ${effective?.proxy_max_streams ?? ''}`} />
        </Form.Item>
        <Form.Item label="空闲超时（秒，1–86400）" name="proxy_idle_timeout_sec">
          <InputNumber min={1} max={86400} style={{ width: '100%' }} placeholder={`继承 ${effective?.proxy_idle_timeout_sec ?? ''}`} />
        </Form.Item>
        <Form.Item label="UDP ASSOCIATE" name="proxy_udp_enabled">
          <Select options={TRI_OPTIONS} />
        </Form.Item>
      </Form>
      </Spin>
    </Drawer>
  )
}
