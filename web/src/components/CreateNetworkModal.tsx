import { useState } from 'react'
import { Alert, Form, Input, Modal, message } from 'antd'
import { api } from '../api'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/

export default function CreateNetworkModal({ open, onClose, onCreated }: Props) {
  const [form] = Form.useForm<{ id: string; name: string }>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await api('/v1/networks', {
        method: 'POST',
        body: JSON.stringify({ id: v.id, name: v.name || v.id }),
      })
      message.success(`组网 ${v.id} 已创建`)
      onCreated()
      onClose()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title="创建组网"
      open={open}
      onOk={() => void submit()}
      confirmLoading={busy}
      onCancel={onClose}
      okText="创建"
      cancelText="取消"
      destroyOnHidden
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        先建网再接入网关；虚拟地址由系统在网络内自动分配（网络内唯一，不同团队/网络可复用相同虚拟段）。
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical" requiredMark={false} preserve={false}>
        <Form.Item
          label="组网 ID（slug，小写字母/数字/-/_）"
          name="id"
          rules={[
            { required: true, message: '请输入组网 ID' },
            { pattern: ID_RE, message: '格式不合规：^[a-z0-9][a-z0-9_-]{0,31}$' },
          ]}
        >
          <Input placeholder="net-c" />
        </Form.Item>
        <Form.Item label="名称" name="name">
          <Input placeholder="厂区 C（缺省与 ID 相同）" />
        </Form.Item>
      </Form>
    </Modal>
  )
}
