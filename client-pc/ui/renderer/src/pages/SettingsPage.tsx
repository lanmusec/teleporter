import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Select, Switch, message } from 'antd'
import { PageHeader } from '../components'
import { shortID } from '../format'
import type { AppSettings, EngineStatus } from '../../../src/shared/types'

interface Props {
  settings: AppSettings
  status: EngineStatus
  version: string
  platform: string
  onSave: (patch: Partial<AppSettings>) => Promise<void>
}

interface Fields {
  center: string
  deviceName: string
  socksListen: string
  preferredGateway: string
  udpEnabled: boolean
  autoStart: boolean
  closeToTray: boolean
}

export default function SettingsPage({ settings, status, version, platform, onSave }: Props) {
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  useEffect(() => {
    form.setFieldsValue({
      center: settings.center,
      deviceName: settings.deviceName,
      socksListen: settings.socksListen,
      preferredGateway: settings.preferredGateway,
      udpEnabled: settings.udpEnabled,
      autoStart: settings.autoStart,
      closeToTray: settings.closeToTray,
    })
  }, [form, settings])

  const save = async () => {
    const v = await form.validateFields()
    setBusy(true)
    setErr('')
    try {
      await onSave({
        center: v.center.trim(),
        deviceName: v.deviceName.trim() || 'My PC',
        socksListen: v.socksListen.trim(),
        preferredGateway: v.preferredGateway || '',
        udpEnabled: v.udpEnabled,
        autoStart: v.autoStart,
        closeToTray: v.closeToTray,
      })
      message.success('设置已保存')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const gateways = status.gateways ?? []

  return (
    <div className="page">
      <PageHeader
        eyebrow="Preferences"
        title="设置"
        description="本地代理端口与首选网关变更会自动重启 engine；中心地址变更后需要重新绑定设备。"
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Form form={form} layout="vertical" requiredMark={false} className="settings-form">
        <section className="panel">
          <div className="eyebrow">Binding</div>
          <h2>中心与设备</h2>
          <Form.Item label="中心接入点" name="center" rules={[{ required: true, message: '请输入中心 multiaddr' }]}>
            <Input className="mono" />
          </Form.Item>
          <Form.Item label="设备名" name="deviceName" rules={[{ required: true, message: '请输入设备名' }]}>
            <Input maxLength={64} />
          </Form.Item>
          <p className="kicker">修改中心地址后，请到本机设备页解除绑定并重新绑定。</p>
        </section>
        <section className="panel">
          <div className="eyebrow">Proxy</div>
          <h2>本地代理</h2>
          <Form.Item
            label="SOCKS5 监听地址"
            name="socksListen"
            rules={[
              { required: true, message: '请输入监听地址' },
              { pattern: /^(127\.0\.0\.1|\[::1\]):\d{1,5}$/, message: '必须绑定 127.0.0.1 或 [::1]' },
            ]}
            extra="默认 127.0.0.1:1080；重启 engine 后生效。"
          >
            <Input className="mono" />
          </Form.Item>
          <Form.Item label="UDP ASSOCIATE" name="udpEnabled" valuePropName="checked" extra="关闭后本地 SOCKS5 拒绝 UDP ASSOCIATE；重启 engine 生效。">
            <Switch checkedChildren="启用" unCheckedChildren="关闭" />
          </Form.Item>
          <Form.Item label="首选网关（域名目标/默认出口）" name="preferredGateway">
            <Select
              allowClear
              placeholder="自动选择"
              options={gateways.map((g) => ({
                value: g.peer_id,
                label: `${shortID(g.peer_id, 16)}${g.latency_ms ? ` · ${g.latency_ms}ms` : ''} · ${(g.egress_cidrs ?? []).join(', ') || '无出口声明'}`,
              }))}
            />
          </Form.Item>
        </section>
        <section className="panel">
          <div className="eyebrow">Lifecycle</div>
          <h2>启动与窗口</h2>
          <Form.Item label="开机自启动" name="autoStart" valuePropName="checked">
            <Switch checkedChildren="开启" unCheckedChildren="关闭" />
          </Form.Item>
          <Form.Item label="关闭窗口时收起到托盘" name="closeToTray" valuePropName="checked">
            <Switch checkedChildren="收起" unCheckedChildren="退出" />
          </Form.Item>
        </section>
        <div className="settings-actions">
          <Button type="primary" loading={busy} onClick={() => void save()}>
            保存设置
          </Button>
          <span className="kicker">
            Teleporter {version} · {platform}
          </span>
        </div>
      </Form>
    </div>
  )
}
