import { useEffect, useState } from 'react'
import { Alert, Button, Col, Form, Input, InputNumber, Modal, Row, Select, Spin, message } from 'antd'
import { CopyOutlined } from '@ant-design/icons'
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

const TTL_OPTIONS = [
  { value: 3600, label: '1 小时' },
  { value: 86400, label: '24 小时' },
  { value: 604800, label: '7 天' },
]

export default function EnrollCommandModal({ open, onClose, network, onCreated }: Props) {
  const [form] = Form.useForm<Fields>()
  const [networks, setNetworks] = useState<Network[]>([])
  const [health, setHealth] = useState<Healthz | null>(null)
  const [plaintext, setPlaintext] = useState<string | null>(null)
  const [createdNetwork, setCreatedNetwork] = useState('')
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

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
      message.error('当前环境不支持自动复制，请手动选择复制')
      return
    }
    navigator.clipboard.writeText(text).then(
      () => message.success('已复制'),
      () => message.error('复制失败，请手动选择复制'),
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
    .map((n) => ({ value: n.id, label: `${n.id}（${n.name || '未命名'}）` }))

  return (
    <Modal
      title={plaintext ? '令牌已生成（明文仅显示一次）' : '生成接入令牌'}
      open={open}
      width={plaintext ? 720 : 520}
      onOk={() => (plaintext ? close() : void submit())}
      confirmLoading={busy}
      onCancel={close}
      okText={plaintext ? '我已保存' : '生成'}
      cancelText={plaintext ? '关闭' : '取消'}
      cancelButtonProps={plaintext ? { style: { display: 'none' } } : undefined}
      okButtonProps={plaintext ? undefined : { disabled: loading }}
    >
      {plaintext ? (
        <>
          <Alert
            type="warning"
            showIcon
            message="请立即复制保存——关闭后将无法再次查看明文"
            style={{ marginBottom: 12 }}
          />
          <div className="kicker" style={{ marginBottom: 4 }}>
            令牌明文（一次性令牌
            {createdNetwork ? `；组网 ${createdNetwork}` : ''}；仅显示这一次）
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
                复制
              </Button>
            </Col>
          </Row>

          {!commandReady && (
            <Alert
              type="warning"
              showIcon
              style={{ marginBottom: 12 }}
              message="tcenter 未配置 enroll_endpoints（配置项 enroll_endpoints），无法生成安装命令；可先手动指定 --registry"
            />
          )}

          <div className="kicker" style={{ marginBottom: 4 }}>
            命令 A · 一键安装（含令牌，复制即用）
          </div>
          <Row gutter={8} style={{ marginBottom: 12 }}>
            <Col flex="auto">
              <Input
                readOnly
                disabled={!commandReady}
                value={cmdToken}
                className="mono"
                placeholder="缺少 enroll_endpoints / peer_id，无法生成安装命令"
                onFocus={(e) => e.target.select()}
              />
            </Col>
            <Col>
              <Button icon={<CopyOutlined />} disabled={!commandReady} onClick={() => copy(cmdToken)}>
                复制
              </Button>
            </Col>
          </Row>

          <div className="kicker" style={{ marginBottom: 4 }}>
            命令 B · 安全变体：执行后粘贴令牌，避免进入 shell 历史
          </div>
          <Row gutter={8} style={{ marginBottom: 12 }}>
            <Col flex="auto">
              <Input
                readOnly
                disabled={!commandReady}
                value={cmdStdin}
                className="mono"
                placeholder="缺少 enroll_endpoints / peer_id，无法生成安装命令"
                onFocus={(e) => e.target.select()}
              />
            </Col>
            <Col>
              <Button icon={<CopyOutlined />} disabled={!commandReady} onClick={() => copy(cmdStdin)}>
                复制
              </Button>
            </Col>
          </Row>

          <Alert
            type="info"
            showIcon
            message="命令含一次性令牌（默认 1 次、短 TTL），勿记录/转发；请在网关离线包目录内执行。"
          />
        </>
      ) : (
        <>
          <p className="kicker" style={{ marginTop: 0 }}>
            签发一次性接入令牌，并在同一处复制网关安装命令（令牌明文仅显示一次）。
          </p>
          {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
          {loading && (
            <div style={{ marginBottom: 12 }}>
              <Spin size="small" /> <span className="kicker">加载组网与 enroll 端点…</span>
            </div>
          )}
          <Form
            form={form}
            layout="vertical"
            requiredMark={false}
            initialValues={{ ttl_sec: 86400, uses: 1 }}
          >
            <Form.Item label="组网" name="network" rules={[{ required: true, message: '请选择组网' }]}>
              <Select
                loading={loading}
                placeholder="选择你有写权限的组网"
                options={networkOptions}
              />
            </Form.Item>
            <Row gutter={12}>
              <Col span={12}>
                <Form.Item label="有效期" name="ttl_sec">
                  <Select options={TTL_OPTIONS} />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item label="可用次数（批量部署可共用）" name="uses">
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
