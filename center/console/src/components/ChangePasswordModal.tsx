import { useState } from 'react'
import { Alert, Form, Input, Modal, message } from 'antd'
import { useTranslation } from 'react-i18next'
import { api, ApiError } from '../api'
import { useAuth } from '../auth'

interface Props {
  open: boolean
  onClose: () => void
  onChanged?: () => void
}

interface Fields {
  old_password: string
  new_password: string
  confirm: string
}

export default function ChangePasswordModal({ open, onClose, onChanged }: Props) {
  const { t } = useTranslation()
  const { refresh } = useAuth()
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const close = () => {
    form.resetFields()
    setErr('')
    onClose()
  }

  const submit = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await api('/v1/auth/password', {
        method: 'PUT',
        body: JSON.stringify({ old_password: v.old_password, new_password: v.new_password }),
      })
      message.success(t('password.success'))
      try {
        await refresh()
      } catch {
        // The session is already reissued after a successful password change; a failed refresh must not block.
      }
      onChanged?.()
      close()
    } catch (e) {
      const ae = e as ApiError
      const code = (ae.code || '').trim().toLowerCase().replace(/\s+/g, '_')
      if (code === 'invalid_credentials' || code === 'invalid_password' || code === 'wrong_password') {
        setErr(t('password.wrongCurrent'))
      } else {
        setErr(ae.message)
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title={t('password.title')}
      open={open}
      onOk={() => void submit()}
      confirmLoading={busy}
      onCancel={close}
      okText={t('password.submit')}
      cancelText={t('common.cancel')}
    >
      <p className="kicker" style={{ marginTop: 0 }}>
        {t('password.note')}
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical" requiredMark={false}>
        <Form.Item
          label={t('password.current')}
          name="old_password"
          rules={[{ required: true, message: t('password.currentRequired') }]}
        >
          <Input.Password autoComplete="current-password" />
        </Form.Item>
        <Form.Item
          label={t('password.new')}
          name="new_password"
          rules={[
            { required: true, message: t('password.newRequired') },
            { min: 8, message: t('password.minLength') },
            { max: 72, message: t('password.maxBytes') },
          ]}
        >
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          label={t('password.confirm')}
          name="confirm"
          dependencies={['new_password']}
          rules={[
            { required: true, message: t('password.confirmRequired') },
            ({ getFieldValue }) => ({
              validator(_, value) {
                if (!value || getFieldValue('new_password') === value) return Promise.resolve()
                return Promise.reject(new Error(t('password.mismatch')))
              },
            }),
          ]}
        >
          <Input.Password autoComplete="new-password" />
        </Form.Item>
      </Form>
    </Modal>
  )
}
