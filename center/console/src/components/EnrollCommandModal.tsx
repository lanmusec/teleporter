import { useEffect, useState } from 'react'
import { Alert, Button, Col, Form, Input, InputNumber, Modal, Row, Select, Spin, message } from 'antd'
import { CopyOutlined } from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { api } from '../api'
import { canWriteNetwork } from '../auth-utils'
import type { Healthz, Network, Token } from '../types'

interface Props {
  open: boolean
  onClose: () => void
  network?: string
  onCreated?: () => void
}

interface CreateResp {
  token: Token
  plaintext: string
}

interface Fields {
  network: string
  ttl_sec: number
  uses: number
}

export default function EnrollCommandModal({ open, onClose, network, onCreated }: Props) {
  const { t } = useTranslation()
  const [form] = Form.useForm<Fields>()
  const [networks, setNetworks] = useState<Network[]>([])
  const [health, setHealth] = useState<Healthz | null>(null)
  const [plaintext, setPlaintext] = useState<string | null>(null)
  const [createdNetwork, setCreatedNetwork] = useState('')
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const ttlOptions = [
    { value: 3600, label: t('enroll.ttl1h') },
    { value: 86400, label: t('enroll.ttl24h') },
    { value: 604800, label: t('enroll.ttl7d') },
  ]

  useEffect(() => {
    if (!open) return
    setPlaintext(null)
    setCreatedNetwork('')
    setNetworks([])
    setHealth(null)
    setErr('')
    setLoading(true)
    form.resetFields()
    if (network) form.setFieldsValue({ network })

    let cancelled = false
    Promise.allSettled([
      api<{ networks: Network[] }>('/v1/networks'),
      api<Healthz>('/v1/healthz'),
    ])
      .then(([netsRes, hzRes]) => {
        if (cancelled) return
        if (netsRes.status === 'fulfilled') {
          setNetworks(netsRes.value.networks ?? [])
        } else {
          setErr((netsRes.reason as Error).message)
        }
        // healthz 失败按“未配置”降级：仍可签发令牌，仅不生成命令。
        if (hzRes.status === 'fulfilled') setHealth(hzRes.value)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [open, network, form])

  // registry = enroll_endpoints[0] + /p2p/<peer_id>；缺任一项则命令整体降级。
  const endpoint = health?.enroll_endpoints?.[0] ?? ''
  const peerID = health?.peer_id ?? ''
  const commandReady = Boolean(endpoint && peerID)
  const registry = commandReady ? `${endpoint}/p2p/${peerID}` : ''
  const cmdToken = commandReady && plaintext ? `sudo ./install.sh --registry ${registry} --token ${plaintext}` : ''
  const cmdStdin = commandReady ? `sudo ./install.sh --registry ${registry} --token-stdin` : ''

  const copy = (text: string) => {
    if (!text) return
    if (!navigator.clipboard) {
      message.error(t('enroll.copyUnsupported'))
      return
    }
    navigator.clipboard.writeText(text).then(
      () => message.success(t('enroll.copied')),
      () => message.error(t('enroll.copyFailed')),
    )
  }

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    try {
      const res = await api<CreateResp>('/v1/tokens', {
        method: 'POST',
        body: JSON.stringify(v),
      })
      setPlaintext(res.plaintext)
      setCreatedNetwork(v.network)
      onCreated?.()
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const close = () => {
    setPlaintext(null)
    setCreatedNetwork('')
    onClose()
  }

  // 只有 owner/admin 可签发令牌；成员所属网络不进入可选项。
  const networkOptions = networks
    .filter(canWriteNetwork)
    .filter((n) => !network || n.id === network)
    .map((n) => ({
      value: n.id,
      label: t('enroll.networkOption', {
        id: n.id,
        name: n.name || t('common.unnamed'),
      }),
    }))

  return (
    <Modal
      title={plaintext ? t('enroll.titleCreated') : t('enroll.titleCreate')}
      open={open}
      width={plaintext ? 720 : 520}
      onOk={() => (plaintext ? close() : void submit())}
      confirmLoading={busy}
      onCancel={close}
      okText={plaintext ? t('enroll.okSaved') : t('enroll.okGenerate')}
      cancelText={plaintext ? t('enroll.close') : t('common.cancel')}
      cancelButtonProps={plaintext ? { style: { display: 'none' } } : undefined}
      okButtonProps={plaintext ? undefined : { disabled: loading }}
    >
      {plaintext ? (
        <>
          <Alert
            type="warning"
            showIcon
            message={t('enroll.saveWarning')}
            style={{ marginBottom: 12 }}
          />
          <div className="kicker" style={{ marginBottom: 4 }}>
            {t('enroll.plaintextLabelPrefix')}
            {createdNetwork ? t('enroll.plaintextNetwork', { network: createdNetwork }) : ''}
            {t('enroll.plaintextLabelSuffix')}
          </div>
          <Row gutter={8} style={{ marginBottom: 12 }}>
            <Col flex="auto">
              <Input
                readOnly
                value={plaintext}
                className="mono"
                onFocus={(e) => e.target.select()}
              />
            </Col>
            <Col>
              <Button icon={<CopyOutlined />} onClick={() => copy(plaintext)}>
                {t('enroll.copy')}
              </Button>
            </Col>
          </Row>

          {!commandReady && (
            <Alert
              type="warning"
              showIcon
              style={{ marginBottom: 12 }}
              message={t('enroll.noEndpoints')}
            />
          )}

          <div className="kicker" style={{ marginBottom: 4 }}>
            {t('enroll.commandA')}
          </div>
          <Row gutter={8} style={{ marginBottom: 12 }}>
            <Col flex="auto">
              <Input
                readOnly
                disabled={!commandReady}
                value={cmdToken}
                className="mono"
                placeholder={t('enroll.missingEndpoints')}
                onFocus={(e) => e.target.select()}
              />
            </Col>
            <Col>
              <Button icon={<CopyOutlined />} disabled={!commandReady} onClick={() => copy(cmdToken)}>
                {t('enroll.copy')}
              </Button>
            </Col>
          </Row>

          <div className="kicker" style={{ marginBottom: 4 }}>
            {t('enroll.commandB')}
          </div>
          <Row gutter={8} style={{ marginBottom: 12 }}>
            <Col flex="auto">
              <Input
                readOnly
                disabled={!commandReady}
                value={cmdStdin}
                className="mono"
                placeholder={t('enroll.missingEndpoints')}
                onFocus={(e) => e.target.select()}
              />
            </Col>
            <Col>
              <Button icon={<CopyOutlined />} disabled={!commandReady} onClick={() => copy(cmdStdin)}>
                {t('enroll.copy')}
              </Button>
            </Col>
          </Row>

          <Alert type="info" showIcon message={t('enroll.commandWarning')} />
        </>
      ) : (
        <>
          <p className="kicker" style={{ marginTop: 0 }}>
            {t('enroll.intro')}
          </p>
          {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
          {loading && (
            <div style={{ marginBottom: 12 }}>
              <Spin size="small" /> <span className="kicker">{t('enroll.loading')}</span>
            </div>
          )}
          <Form
            form={form}
            layout="vertical"
            requiredMark={false}
            initialValues={{ ttl_sec: 86400, uses: 1 }}
          >
            <Form.Item
              label={t('enroll.network')}
              name="network"
              rules={[{ required: true, message: t('enroll.networkRequired') }]}
            >
              <Select
                loading={loading}
                placeholder={t('enroll.networkPlaceholder')}
                options={networkOptions}
              />
            </Form.Item>
            <Row gutter={12}>
              <Col span={12}>
                <Form.Item label={t('enroll.ttl')} name="ttl_sec">
                  <Select options={ttlOptions} />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item label={t('enroll.uses')} name="uses">
                  <InputNumber min={1} max={100000} style={{ width: '100%' }} />
                </Form.Item>
              </Col>
            </Row>
          </Form>
        </>
      )}
    </Modal>
  )
}
