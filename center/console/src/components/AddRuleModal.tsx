import { useEffect, useState } from 'react'
import { Alert, Form, Input, Modal, Select, message } from 'antd'
import { api, enc } from '../api'

interface Props {
  network: string
  open: boolean
  onClose: () => void
  onDone: () => void
}

interface Fields {
  source_vnet: string
  dest_vnet: string
  protocol: string
  ports?: string
}

export default function AddRuleModal({ network, open, onClose, onDone }: Props) {
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const protocol = Form.useWatch('protocol', form) ?? 'tcp'
  const portsDisabled = protocol === 'any' || protocol === 'icmp'

  useEffect(() => {
    if (open) {
      form.resetFields()
      setErr('')
    }
  }, [open, form])

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await api(`/v1/networks/${enc(network)}/acl`, {
        method: 'POST',
        body: JSON.stringify({
          source_vnet: v.source_vnet,
          dest_vnet: v.dest_vnet,
          protocol: v.protocol,
          ports: portsDisabled ? '' : (v.ports ?? ''),
        }),
      })
      message.success('规则已添加')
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
      title="新增 ACL 规则"
      open={open}
      onOk={() => void submit()}
      confirmLoading={busy}
      onCancel={onClose}
      okText="添加"
      cancelText="取消"
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        默认拒绝，逐条授权；源/目标支持通配符 *。
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical" requiredMark={false} initialValues={{ protocol: 'tcp' }}>
        <div style={{ display: 'flex', gap: 12 }}>
          <Form.Item
            label="源虚拟段"
            name="source_vnet"
            style={{ flex: 1 }}
            rules={[{ required: true, message: '请输入源虚拟段' }]}
          >
            <Input placeholder="10.240.0.0/24 或 *" />
          </Form.Item>
          <Form.Item
            label="目标虚拟段"
            name="dest_vnet"
            style={{ flex: 1 }}
            rules={[{ required: true, message: '请输入目标虚拟段' }]}
          >
            <Input placeholder="10.240.1.0/24 或 *" />
          </Form.Item>
        </div>
        <div style={{ display: 'flex', gap: 12 }}>
          <Form.Item label="协议" name="protocol" style={{ flex: 1 }}>
            <Select options={['tcp', 'udp', 'icmp', 'any'].map((v) => ({ value: v, label: v }))} />
          </Form.Item>
          <Form.Item label="端口（any/icmp 留空）" name="ports" style={{ flex: 1 }}>
            <Input placeholder="80,443" disabled={portsDisabled} />
          </Form.Item>
        </div>
      </Form>
    </Modal>
  )
}
