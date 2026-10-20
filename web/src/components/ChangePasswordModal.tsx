import { useState } from 'react'
import { Alert, Form, Input, Modal, message } from 'antd'
import { api } from '../api'

interface Props {
  open: boolean
  onClose: () => void
}

interface Fields {
  old_password: string
  new_password: string
  confirm: string
}

export default function ChangePasswordModal({ open, onClose }: Props) {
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
      await api('/v1/admin/password', {
        method: 'PUT',
        body: JSON.stringify({ old_password: v.old_password, new_password: v.new_password }),
      })
      message.success('密码已修改，其它登录会话已失效')
      close()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title="修改管理员密码" open={open} onOk={() => void submit()} confirmLoading={busy} onCancel={close} okText="修改" cancelText="取消">
      <p className="kicker" style={{ marginTop: 0 }}>
        密码持久化在中心存储（优先于配置文件）；修改成功后其它会话全部退出。
      </p>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Form form={form} layout="vertical" requiredMark={false}>
        <Form.Item label="当前密码" name="old_password" rules={[{ required: true, message: '请输入当前密码' }]}>
          <Input.Password autoComplete="current-password" />
        </Form.Item>
        <Form.Item
          label="新密码（8–72 字节）"
          name="new_password"
          rules={[
            { required: true, message: '请输入新密码' },
            { min: 8, message: '至少 8 个字符' },
            { max: 72, message: '不能超过 72 字节' },
          ]}
        >
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          label="确认新密码"
          name="confirm"
          dependencies={['new_password']}
          rules={[
            { required: true, message: '请再次输入新密码' },
            ({ getFieldValue }) => ({
              validator(_, value) {
                if (!value || getFieldValue('new_password') === value) return Promise.resolve()
                return Promise.reject(new Error('两次输入不一致'))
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
