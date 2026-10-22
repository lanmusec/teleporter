import { useEffect, useState } from 'react'
import { Alert, Form, Input, Modal, Select, Switch, message } from 'antd'
import { api, enc } from '../api'

interface Props {
  network: string
  open: boolean
  onClose: () => void
  onDone: () => void
}

interface Fields {
  dest_cidr: string
  protocol: 'tcp' | 'udp'
  ports?: string
  enabled: boolean
}

export default function AddRuleModal({ network, open, onClose, onDone }: Props) {
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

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
      await api(`/v1/networks/${enc(network)}/proxy-acl`, {
        method: 'POST',
        body: JSON.stringify({
          dest_cidr: v.dest_cidr.trim(),
          protocol: v.protocol,
          ports: (v.ports ?? '').trim(),
          enabled: v.enabled ?? true,
        }),
      })
      message.success('代理规则已添加')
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
      title="新增代理 ACL 规则"
      open={open}
      onOk={() => void submit()}
      confirmLoading={busy}
      onCancel={onClose}
      okText="添加"
      cancelText="取消"
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        默认拒绝；网络成员自动获得代理权限，但只能访问此处授权的目标 CIDR /
        协议 / 端口。域名由网关解析后按 IP 校验。
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form
        form={form}
        layout="vertical"
        requiredMark={false}
        initialValues={{ protocol: 'tcp', enabled: true }}
      >
        <Form.Item
          label="目标 CIDR"
          name="dest_cidr"
          rules={[{ required: true, message: '请输入目标 CIDR' }]}
        >
          <Input placeholder="192.168.1.0/24" className="mono" />
        </Form.Item>
        <div style={{ display: 'flex', gap: 12 }}>
          <Form.Item label="协议" name="protocol" style={{ flex: 1 }}>
            <Select options={['tcp', 'udp'].map((v) => ({ value: v, label: v }))} />
          </Form.Item>
          <Form.Item
            label="端口"
            name="ports"
            style={{ flex: 1 }}
            extra="留空 = 任意端口；支持 443、80,443、8000-9000"
          >
            <Input placeholder="443" className="mono" />
          </Form.Item>
        </div>
        <Form.Item label="启用" name="enabled" valuePropName="checked">
          <Switch checkedChildren="启用" unCheckedChildren="停用" />
        </Form.Item>
      </Form>
    </Modal>
  )
}
