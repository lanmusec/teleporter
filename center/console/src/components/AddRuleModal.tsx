import { useEffect, useState } from 'react'
import { Alert, Form, Input, Modal, Select, Switch, message } from 'antd'
import { useTranslation } from 'react-i18next'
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
  const { t } = useTranslation()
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
      message.success(t('acl.added'))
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
      title={t('acl.modal.title')}
      open={open}
      onOk={() => void submit()}
      confirmLoading={busy}
      onCancel={onClose}
      okText={t('common.add')}
      cancelText={t('common.cancel')}
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        {t('acl.modal.note')}
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form
        form={form}
        layout="vertical"
        requiredMark={false}
        initialValues={{ protocol: 'tcp', enabled: true }}
      >
        <Form.Item
          label={t('acl.modal.destCidr')}
          name="dest_cidr"
          rules={[{ required: true, message: t('acl.modal.destRequired') }]}
        >
          <Input placeholder="192.168.1.0/24" className="mono" />
        </Form.Item>
        <div style={{ display: 'flex', gap: 12 }}>
          <Form.Item label={t('acl.modal.protocol')} name="protocol" style={{ flex: 1 }}>
            <Select options={['tcp', 'udp'].map((v) => ({ value: v, label: v }))} />
          </Form.Item>
          <Form.Item
            label={t('acl.modal.ports')}
            name="ports"
            style={{ flex: 1 }}
            extra={t('acl.modal.portsExtra')}
          >
            <Input placeholder="443" className="mono" />
          </Form.Item>
        </div>
        <Form.Item label={t('acl.modal.enable')} name="enabled" valuePropName="checked">
          <Switch
            checkedChildren={t('common.enabled')}
            unCheckedChildren={t('common.disabledState')}
          />
        </Form.Item>
      </Form>
    </Modal>
  )
}
