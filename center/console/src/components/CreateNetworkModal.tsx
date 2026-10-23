import { useState } from 'react'
import { Alert, Form, Input, Modal, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api } from '../api'

interface Props {
  open: boolean
  onClose: () => void
  onCreated: () => void
}

interface Fields {
  id: string
  name?: string
}

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/

export default function CreateNetworkModal({ open, onClose, onCreated }: Props) {
  const { t } = useTranslation()
  const [form] = Form.useForm<Fields>()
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
      message.success(t('createNetwork.created', { id: v.id }))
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
      title={t('createNetwork.title')}
      open={open}
      onOk={() => void submit()}
      confirmLoading={busy}
      onCancel={onClose}
      okText={t('common.create')}
      cancelText={t('common.cancel')}
      destroyOnHidden
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        {t('createNetwork.note')}
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical" requiredMark={false} preserve={false}>
        <Form.Item
          label={t('createNetwork.idLabel')}
          name="id"
          rules={[
            { required: true, message: t('createNetwork.idRequired') },
            { pattern: ID_RE, message: t('createNetwork.idPattern') },
          ]}
        >
          <Input placeholder="net-c" />
        </Form.Item>
        <Form.Item label={t('common.name')} name="name">
          <Input placeholder={t('createNetwork.namePlaceholder')} />
        </Form.Item>
      </Form>
    </Modal>
  )
}
