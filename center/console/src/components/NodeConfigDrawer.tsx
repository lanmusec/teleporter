import { useEffect, useState } from 'react'
import { Alert, Button, Descriptions, Drawer, Form, InputNumber, Select, Space, Spin, Tag, Typography, message } from 'antd'
import { useTranslation } from 'react-i18next'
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

function tri(v: boolean | undefined): 'inherit' | 'on' | 'off' {
  if (v === undefined) return 'inherit'
  return v ? 'on' : 'off'
}

export default function NodeConfigDrawer({ network, node, open, onClose, onSaved }: Props) {
  const { t } = useTranslation()
  const [form] = Form.useForm<Fields>()
  const [effective, setEffective] = useState<NodeConfig | null>(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(false)

  const triOptions = [
    { value: 'inherit', label: t('nodeConfig.inherit') },
    { value: 'on', label: t('nodeConfig.on') },
    { value: 'off', label: t('nodeConfig.off') },
  ]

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
      message.success(t('nodeConfig.saved'))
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
      <Tag color="orange">{t('common.pendingRestart')}</Tag>
    ) : applied === 0 ? (
      <Tag>{t('common.notReported')}</Tag>
    ) : applied < current ? (
      <Tag color="gold">{t('common.pendingApply')}</Tag>
    ) : (
      <Tag color="green">{t('common.latest')}</Tag>
    )

  return (
    <Drawer
      title={t('nodeConfig.title', { peer: shortId(node?.peer_id ?? '', 16) })}
      width={560}
      open={open}
      onClose={onClose}
      footer={
        <Space style={{ float: 'right' }}>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button type="primary" loading={busy} onClick={() => void save()}>
            {t('nodeConfig.save')}
          </Button>
        </Space>
      }
    >
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Spin spinning={loading} tip={t('config.loading')}>
      <Descriptions
        column={1}
        size="small"
        bordered
        style={{ marginBottom: 18 }}
        items={[
          { key: 'net', label: t('nodeConfig.network'), children: <span className="mono">{network}</span> },
          {
            key: 'rev',
            label: t('nodeConfig.configRevision'),
            children: (
              <>
                <span className="kicker">
                  {t('nodeConfig.revisionValue', {
                    current,
                    applied: applied === 0 ? t('common.none') : applied,
                  })}
                </span>{' '}
                {revTag}
              </>
            ),
          },
          {
            key: 'egress',
            label: t('nodeConfig.effectiveEgress'),
            children: effective?.egress_cidrs?.length ? (
              effective.egress_cidrs.map((s) => (
                <Tag key={s} className="mono">
                  {s}
                </Tag>
              ))
            ) : (
              <span className="kicker">{t('common.none')}</span>
            ),
          },
          {
            key: 'renew',
            label: t('nodeConfig.renew'),
            children: t('common.seconds', { value: effective?.renew_interval_sec ?? t('common.none') }),
          },
          { key: 'streams', label: t('nodeConfig.maxStreams'), children: effective?.proxy_max_streams ?? t('common.none') },
          {
            key: 'idle',
            label: t('nodeConfig.idle'),
            children: t('common.seconds', { value: effective?.proxy_idle_timeout_sec ?? t('common.none') }),
          },
          {
            key: 'udp',
            label: t('nodeConfig.udp'),
            children: effective?.proxy_udp_enabled ? t('nodeConfig.on') : t('nodeConfig.off'),
          },
        ]}
      />
      <Typography.Title level={5} style={{ marginTop: 0 }}>
        {t('nodeConfig.overrideTitle')}
      </Typography.Title>
      <Form form={form} layout="vertical" requiredMark={false}>
        <Form.Item
          label={t('nodeConfig.egressOverride')}
          name="egress_cidrs"
          extra={t('nodeConfig.egressOverrideExtra')}
        >
          <Select
            mode="tags"
            open={false}
            suffixIcon={null}
            placeholder={t('nodeConfig.inheritPlaceholder')}
            tokenSeparators={[',', ' ']}
          />
        </Form.Item>
        <Form.Item label={t('nodeConfig.renewLabel')} name="renew_interval_sec">
          <InputNumber min={1} max={3600} style={{ width: '100%' }} placeholder={t('nodeConfig.inheritValuePlaceholder', { value: effective?.renew_interval_sec ?? '' })} />
        </Form.Item>
        <Form.Item label={t('nodeConfig.maxStreamsLabel')} name="proxy_max_streams">
          <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder={t('nodeConfig.inheritValuePlaceholder', { value: effective?.proxy_max_streams ?? '' })} />
        </Form.Item>
        <Form.Item label={t('nodeConfig.idleLabel')} name="proxy_idle_timeout_sec">
          <InputNumber min={1} max={86400} style={{ width: '100%' }} placeholder={t('nodeConfig.inheritValuePlaceholder', { value: effective?.proxy_idle_timeout_sec ?? '' })} />
        </Form.Item>
        <Form.Item label={t('nodeConfig.udp')} name="proxy_udp_enabled">
          <Select options={triOptions} />
        </Form.Item>
      </Form>
      </Spin>
    </Drawer>
  )
}
