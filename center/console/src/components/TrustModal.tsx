import { useEffect, useState } from 'react'
import { Alert, Form, Input, Modal, Select, message } from 'antd'
import { api, enc } from '../api'

interface Props {
  network: string
  vnetOptions: string[]
  open: boolean
  onClose: () => void
  onDone: () => void
}

interface Fields {
  a: string
  b: string
  protocol: string
  ports?: string
}

export default function TrustModal({ network, vnetOptions, open, onClose, onDone }: Props) {
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const protocol = Form.useWatch('protocol', form) ?? 'any'
  const portsDisabled = protocol === 'any' || protocol === 'icmp'

  useEffect(() => {
    if (open) {
      form.resetFields()
      setErr('')
    }
  }, [open, form])

  const options = ['*', ...vnetOptions].map((v) => ({ value: v, label: v }))

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await api(`/v1/networks/${enc(network)}/acl/trust`, {
        method: 'POST',
        body: JSON.stringify({
          vnet_a: v.a,
          vnet_b: v.b,
          protocol: v.protocol,
          ports: portsDisabled ? '' : (v.ports ?? ''),
        }),
      })
      message.success('已生成双向互信规则')
      onDone()
      onClose()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title="一键互信"
      open={open}
      onOk={() => void submit()}
      confirmLoading={busy}
      onCancel={onClose}
      okText="生成双向规则"
      cancelText="取消"
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        一次生成双向规则；两栏都选 * 即全网互信（单条 * → *）。
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form
        form={form}
        layout="vertical"
        requiredMark={false}
        initialValues={{ a: '*', b: '*', protocol: 'any' }}
      >
        <div style={{ display: 'flex', gap: 12 }}>
          <Form.Item label="网段 A" name="a" style={{ flex: 1 }} rules={[{ required: true }]}>
            <Select options={options} />
          </Form.Item>
          <Form.Item label="网段 B" name="b" style={{ flex: 1 }} rules={[{ required: true }]}>
            <Select options={options} />
          </Form.Item>
        </div>
        <div style={{ display: 'flex', gap: 12 }}>
          <Form.Item label="协议" name="protocol" style={{ flex: 1 }}>
            <Select
              options={['any', 'tcp', 'udp', 'icmp'].map((v) => ({ value: v, label: v }))}
            />
          </Form.Item>
          <Form.Item label="端口（非 any；空 = 任意）" name="ports" style={{ flex: 1 }}>
            <Input placeholder="如 8080,8000-9000" disabled={portsDisabled} />
          </Form.Item>
        </div>
      </Form>
    </Modal>
  )
}
