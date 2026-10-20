import { useEffect, useState } from 'react'
import { Alert, Form, Input, Modal, Spin, Tag, message } from 'antd'
import { api } from '../api'
import type { VnetPool } from '../types'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/

export default function CreateNetworkModal({ open, onClose, onCreated }: Props) {
  const [form] = Form.useForm<{ id: string; name: string; vnet_segment: string }>()
  const [pool, setPool] = useState<VnetPool | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!open) return
    form.resetFields()
    setErr('')
    setPool(null)
    api<VnetPool>('/v1/vnet-pool')
      .then((p) => {
        setPool(p)
        if (p.suggestion) form.setFieldsValue({ vnet_segment: p.suggestion })
      })
      .catch((e) => setErr((e as Error).message))
  }, [open, form])

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await api('/v1/networks', {
        method: 'POST',
        body: JSON.stringify({ id: v.id, name: v.name || v.id, vnet_segment: v.vnet_segment }),
      })
      message.success(`组网 ${v.id} 已创建（虚拟段 ${v.vnet_segment}）`)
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
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        先建网再接入网关；虚拟段为必填规划——段内为节点分配虚拟地址（不重叠、可见方可规划）。
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      {!pool && !err && (
        <div style={{ marginBottom: 12 }}>
          <Spin size="small" /> <span className="kicker">加载虚拟段视图…</span>
        </div>
      )}
      {pool && (
        <div style={{ marginBottom: 12 }}>
          <div className="kicker">
            池 <code>{pool.pool}</code> · 已用段：
            {pool.segments.length
              ? pool.segments.map((s) => (
                  <Tag key={s.cidr} className="mono">
                    {s.owner_id} {s.cidr}
                  </Tag>
                ))
              : ' 无'}
          </div>
          <div className="kicker" style={{ marginTop: 4 }}>
            空闲：
            {pool.free.slice(0, 5).map((f) => (
              <Tag key={f} className="mono">
                {f}
              </Tag>
            ))}
            {pool.free.length > 5 ? ' …' : ''}
          </div>
        </div>
      )}
      <Form form={form} layout="vertical" requiredMark={false}>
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
        <Form.Item
          label="虚拟网段（必填，已按空闲情况预填建议值）"
          name="vnet_segment"
          rules={[{ required: true, message: '请输入虚拟网段' }]}
          extra="如 10.240.16.0/20；需落在池内且与已用段不重叠（重叠时服务端会给出最近可用建议）"
        >
          <Input className="mono" placeholder="10.240.16.0/20" />
        </Form.Item>
      </Form>
    </Modal>
  )
}
