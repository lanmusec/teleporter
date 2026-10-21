import { useEffect, useState } from 'react'
import { Alert, AutoComplete, Form, Input, Modal, message } from 'antd'
import { api } from '../api'
import type { VnetPlacementOverview } from '../types'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

interface Fields {
  id: string
  name?: string
  vnet_placement?: string
}

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/

export default function CreateNetworkModal({ open, onClose, onCreated }: Props) {
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [placements, setPlacements] = useState<VnetPlacementOverview | null>(null)
  const [placementErr, setPlacementErr] = useState('')
  const [placementLoading, setPlacementLoading] = useState(false)

  // 空闲段接口仅 owner/admin 可读；失败时降级为手动输入，不阻塞建网。
  useEffect(() => {
    if (!open) return
    let cancelled = false
    setPlacements(null)
    setPlacementErr('')
    setPlacementLoading(true)
    api<VnetPlacementOverview>('/v1/vnet-placements')
      .then((res) => {
        if (!cancelled) setPlacements(res)
      })
      .catch((e) => {
        if (!cancelled) setPlacementErr((e as Error).message)
      })
      .finally(() => {
        if (!cancelled) setPlacementLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [open])

  const submit = async () => {
    const v = await form.validateFields()
    const placement = (v.vnet_placement ?? '').trim()
    setBusy(true)
    setErr('')
    try {
      await api('/v1/networks', {
        method: 'POST',
        body: JSON.stringify({
          id: v.id,
          name: v.name || v.id,
          ...(placement ? { vnet_placement: placement } : {}),
        }),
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

  const placementHint = placementLoading ? (
    '正在加载空闲虚拟段…'
  ) : placementErr ? (
    <>无法加载空闲段（{placementErr}）；可直接输入 CIDR，留空由后端自动分配。</>
  ) : placements ? (
    <>
      虚拟地址空间 <span className="mono">{placements.space}</span>；建议{' '}
      <span className="mono">{placements.suggested || '—'}</span>。留空 = 自动分配 /{placements.prefix}。
    </>
  ) : null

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
        每个网络分配独立的虚拟段（placement），网关虚拟地址在段内自动分配；未设置放置的 legacy
        网络不能与其他网络互联。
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
        <Form.Item
          label="虚拟段放置（vnet_placement，可选）"
          name="vnet_placement"
          extra={
            <>
              <div>{placementHint}</div>
              <div>legacy 网络（未设置放置）不能参与互联。</div>
            </>
          }
        >
          <AutoComplete
            allowClear
            placeholder="留空 = 自动分配（推荐）"
            options={(placements?.free ?? []).map((c) => ({
              value: c,
              label: c === placements?.suggested ? `${c}（建议）` : c,
            }))}
          />
        </Form.Item>
      </Form>
    </Modal>
  )
}
