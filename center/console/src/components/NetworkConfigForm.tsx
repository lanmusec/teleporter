import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, InputNumber, Select, Space, Spin, Switch, Typography, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import type { NodeConfig } from '../types'

interface Props {
  network: string
  readOnly?: boolean
}

interface Fields {
  egress_cidrs?: string[]
  renew_interval_sec: number
  proxy_max_streams: number
  proxy_idle_timeout_sec: number
  proxy_udp_enabled: boolean
}

// NetworkConfigForm 编辑网络默认配置（生效 = 网络默认 ⊕ 节点覆盖）。
// 中继字段（region/配额）对网关无意义，保存时原样回传保持占位一致。
export default function NetworkConfigForm({ network, readOnly = false }: Props) {
  const { t } = useTranslation()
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
        egress_cidrs: res.config.egress_cidrs ?? [],
        renew_interval_sec: res.config.renew_interval_sec,
        proxy_max_streams: res.config.proxy_max_streams,
        proxy_idle_timeout_sec: res.config.proxy_idle_timeout_sec,
        proxy_udp_enabled: res.config.proxy_udp_enabled,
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
        egress_cidrs: v.egress_cidrs ?? [],
        renew_interval_sec: v.renew_interval_sec,
        proxy_max_streams: v.proxy_max_streams,
        proxy_idle_timeout_sec: v.proxy_idle_timeout_sec,
        proxy_udp_enabled: v.proxy_udp_enabled,
      }
      const res = await api<{ config_revision: number }>(`/v1/networks/${enc(network)}/config`, {
        method: 'PUT',
        body: JSON.stringify(merged),
      })
      setRevision(res.config_revision)
      message.success(t('config.saved'))
      void load()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <Spin spinning={loading} tip={t('config.loading')}>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message={
          <>
            {t('config.notePrefix')}
            <strong>{t('config.noteStrong')}</strong>
            {t('config.noteSuffix')}
            {revision !== null && (
              <span className="kicker" style={{ marginLeft: 8 }}>
                {t('config.revision', { revision })}
              </span>
            )}
          </>
        }
      />
      {readOnly && (
        <Alert
          type="warning"
          showIcon
          message={t('config.readOnly')}
          style={{ marginBottom: 16 }}
        />
      )}
      <Form form={form} layout="vertical" requiredMark={false} style={{ maxWidth: 560 }} disabled={readOnly}>
        <Form.Item
          label={t('config.egress')}
          name="egress_cidrs"
          extra={t('config.egressExtra')}
        >
          <Select mode="tags" open={false} suffixIcon={null} placeholder={t('config.egressPlaceholder')} tokenSeparators={[',', ' ']} />
        </Form.Item>
        <Form.Item label={t('config.renew')} name="renew_interval_sec">
          <InputNumber min={1} max={3600} style={{ width: '100%' }} />
        </Form.Item>
        <Form.Item label={t('config.maxStreams')} name="proxy_max_streams">
          <InputNumber min={1} max={65535} style={{ width: '100%' }} />
        </Form.Item>
        <Form.Item label={t('config.idle')} name="proxy_idle_timeout_sec">
          <InputNumber min={1} max={86400} style={{ width: '100%' }} />
        </Form.Item>
        <Form.Item label={t('config.udp')} name="proxy_udp_enabled" valuePropName="checked">
          <Switch checkedChildren={t('config.on')} unCheckedChildren={t('config.off')} />
        </Form.Item>
        {!readOnly && (
          <Space>
            <Button type="primary" loading={busy} onClick={() => void save()}>
              {t('common.save')}
            </Button>
            <Button onClick={() => void load()}>{t('common.reset')}</Button>
          </Space>
        )}
      </Form>
      <Typography.Paragraph className="kicker" style={{ marginTop: 16, marginBottom: 0 }}>
        {t('config.relayNote')}
      </Typography.Paragraph>
      </Spin>
    </>
  )
}
