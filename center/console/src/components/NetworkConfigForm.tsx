import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, InputNumber, Select, Space, Spin, Switch, Typography, message } from 'antd'
import { api, enc } from '../api'
import type { NodeConfig } from '../types'

interface Props {
  network: string
  readOnly?: boolean
}

interface Fields {
  reachable_subnets?: string[]
  renew_interval_sec: number
  tun_mtu: number
  mss_clamp: boolean
  datapath_enabled: boolean
}

// NetworkConfigForm 编辑网络默认配置（生效 = 网络默认 ⊕ 节点覆盖）。
// 中继字段（region/配额）对网关无意义，保存时原样回传保持占位一致。
export default function NetworkConfigForm({ network, readOnly = false }: Props) {
  const [form] = Form.useForm<Fields>()
  const [full, setFull] = useState<NodeConfig | null>(null)
  const [revision, setRevision] = useState<number | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api<{ config: NodeConfig; config_revision: number }>(
        `/v1/networks/${enc(network)}/config`,
      )
      setFull(res.config)
      setRevision(res.config_revision)
      form.setFieldsValue({
        reachable_subnets: res.config.reachable_subnets ?? [],
        renew_interval_sec: res.config.renew_interval_sec,
        tun_mtu: res.config.tun_mtu,
        mss_clamp: res.config.mss_clamp,
        datapath_enabled: res.config.datapath_enabled,
      })
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }, [network, form])

  useEffect(() => {
    void load()
  }, [load])

  const save = async () => {
    if (!full) return
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      const merged: NodeConfig = {
        ...full,
        reachable_subnets: v.reachable_subnets ?? [],
        renew_interval_sec: v.renew_interval_sec,
        tun_mtu: v.tun_mtu,
        mss_clamp: v.mss_clamp,
        datapath_enabled: v.datapath_enabled,
      }
      const res = await api<{ config_revision: number }>(`/v1/networks/${enc(network)}/config`, {
        method: 'PUT',
        body: JSON.stringify(merged),
      })
      setRevision(res.config_revision)
      message.success('网络默认配置已保存，随下次同步生效')
      void load()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Spin spinning={loading} tip="加载中…">
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message={
          <>
            网络默认配置对网内<strong>未被节点覆盖</strong>的项生效；变更随下次同步下发——
            续约间隔 / MSS 即时热更，TUN MTU / 数据面开关需节点重启。
            {revision !== null && (
              <span className="kicker" style={{ marginLeft: 8 }}>
                当前 config_revision {revision}
              </span>
            )}
          </>
        }
      />
      {readOnly && (
        <Alert
          type="warning"
          showIcon
          message="只读成员：可查看网络配置，不能修改。"
          style={{ marginBottom: 16 }}
        />
      )}
      <Form form={form} layout="vertical" requiredMark={false} style={{ maxWidth: 560 }} disabled={readOnly}>
        <Form.Item
          label="可达网段"
          name="reachable_subnets"
          extra="网络级网段缺省（一般留空：各节点以自身声明/覆盖为准）"
        >
          <Select mode="tags" open={false} suffixIcon={null} placeholder="留空 = 各节点自有" tokenSeparators={[',', ' ']} />
        </Form.Item>
        <Form.Item label="续约间隔（秒，1–3600）" name="renew_interval_sec">
          <InputNumber min={1} max={3600} style={{ width: '100%' }} />
        </Form.Item>
        <Form.Item label="TUN MTU（576–9000）" name="tun_mtu">
          <InputNumber min={576} max={9000} style={{ width: '100%' }} />
        </Form.Item>
        <Form.Item label="MSS 夹紧" name="mss_clamp" valuePropName="checked">
          <Switch checkedChildren="开启" unCheckedChildren="关闭" />
        </Form.Item>
        <Form.Item label="数据面" name="datapath_enabled" valuePropName="checked">
          <Switch checkedChildren="启用" unCheckedChildren="关闭" />
        </Form.Item>
        {!readOnly && (
          <Space>
            <Button type="primary" loading={busy} onClick={() => void save()}>
              保存
            </Button>
            <Button onClick={() => void load()}>重置</Button>
          </Space>
        )}
      </Form>
      <Typography.Paragraph className="kicker" style={{ marginTop: 16, marginBottom: 0 }}>
        中继（trelay）的 region 与配额是全局配置，在“中继”页由系统管理员编辑。
      </Typography.Paragraph>
      </Spin>
    </>
  )
}
