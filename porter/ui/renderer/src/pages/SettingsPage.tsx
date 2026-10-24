import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Popconfirm, Select, Switch, message } from 'antd'
import { PageHeader } from '../components'
import { shortID } from '../format'
import type {
  AppSettings,
  EngineStatus,
  IdentitySummary,
  SystemProxyState,
} from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary
  settings: AppSettings
  status: EngineStatus
  systemProxy: SystemProxyState
  version: string
  platform: string
  onSave: (patch: Partial<AppSettings>) => Promise<void>
  onSetSystemProxy: (enabled: boolean) => Promise<SystemProxyState>
  onUninstallSystemProxy: () => Promise<SystemProxyState>
}

interface Fields {
  center: string
  socksListen: string
  httpListen: string
  preferredGateway: string
  udpEnabled: boolean
  autoStart: boolean
  closeToTray: boolean
}

export default function SettingsPage({
  identity,
  settings,
  status,
  systemProxy,
  version,
  platform,
  onSave,
  onSetSystemProxy,
  onUninstallSystemProxy,
}: Props) {
  const [form] = Form.useForm<Fields>()
  const [busy, setBusy] = useState(false)
  const [proxyBusy, setProxyBusy] = useState(false)
  const [err, setErr] = useState('')

  useEffect(() => {
    form.setFieldsValue({
      center: settings.center,
      socksListen: settings.socksListen,
      httpListen: settings.httpListen,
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
        socksListen: v.socksListen.trim(),
        httpListen: v.httpListen.trim(),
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

  const toggleProxy = async (enabled: boolean) => {
    setProxyBusy(true)
    setErr('')
    try {
      await onSetSystemProxy(enabled)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setProxyBusy(false)
    }
  }

  const removeHelper = async () => {
    setProxyBusy(true)
    setErr('')
    try {
      const state = await onUninstallSystemProxy()
      message.success(state.message || '系统代理组件已移除')
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setProxyBusy(false)
    }
  }

  const gateways = status.gateways ?? []
  const proxyTransient =
    systemProxy.phase === 'installing' ||
    systemProxy.phase === 'enabling' ||
    systemProxy.phase === 'restoring'
  const proxyToggleDisabled =
    proxyBusy ||
    proxyTransient ||
    systemProxy.phase === 'unsupported' ||
    (status.state !== 'online' && systemProxy.phase !== 'active')
  const canUninstall = !proxyBusy && systemProxy.phase !== 'unsupported'

  return (
    <div className="page">
      <PageHeader
        eyebrow="Preferences"
        title="设置"
        description="本地代理端口与首选网关变更会自动重启 engine；中心地址变更后需要退出登录并重新绑定设备。"
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Form form={form} layout="vertical" requiredMark={false} className="settings-form">
        <section className="panel">
          <div className="eyebrow">Binding</div>
          <h2>中心与设备</h2>
          <Form.Item label="中心接入点" name="center" rules={[{ required: true, message: '请输入中心 multiaddr' }]}>
            <Input className="mono" />
          </Form.Item>
          <Form.Item
            label="设备名"
            extra="设备名在绑定时确定，客户端不可修改；如需更换，请退出登录后重新绑定。"
          >
            <Input className="device-name-input is-locked" value={identity.deviceName} readOnly />
          </Form.Item>
          <p className="kicker">修改中心地址后，请退出登录并重新绑定设备。</p>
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
          <Form.Item
            label="HTTP 监听地址"
            name="httpListen"
            rules={[
              { required: true, message: '请输入监听地址' },
              { pattern: /^(127\.0\.0\.1|\[::1\]):\d{1,5}$/, message: '必须绑定 127.0.0.1 或 [::1]' },
            ]}
            extra="默认 127.0.0.1:1081；支持普通 HTTP 与 CONNECT，系统代理的 HTTP/HTTPS 指向此端口。"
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
          <div className="eyebrow">System proxy</div>
          <h2>系统代理</h2>
          <div className="settings-row">
            <div>
              <div className="settings-row__label">一键设置系统代理</div>
              <div className="kicker">
                HTTP/HTTPS 指向本地 HTTP 代理，SOCKS 指向本地 SOCKS5；仅 engine 在线时生效。
              </div>
            </div>
            <Switch
              checked={systemProxy.desired}
              loading={proxyTransient || proxyBusy}
              disabled={proxyToggleDisabled}
              checkedChildren="开启"
              unCheckedChildren="关闭"
              onChange={(checked) => void toggleProxy(checked)}
            />
          </div>
          <div className="settings-proxy-status">
            <span className={`status-pill is-${phaseTone(systemProxy.phase)}`}>
              <span className="status-pill__dot" />
              {phaseLabel(systemProxy)}
            </span>
            {systemProxy.message && <span className="kicker">{systemProxy.message}</span>}
            {systemProxy.helperVersion && <span className="kicker">组件 {systemProxy.helperVersion}</span>}
          </div>
          {systemProxy.phase === 'conflict' && (
            <Alert
              type="warning"
              showIcon
              style={{ marginTop: 12 }}
              message="检测到其他程序修改了代理设置"
              description="已保留用户修改，不会覆盖。请在关闭相关软件后再次切换开关以重试恢复。"
            />
          )}
          <div className="notice" style={{ marginTop: 14 }}>
            <span>行为说明</span>
            <p>
              首次开启会安装常驻系统代理组件（macOS 需要一次管理员授权）。退出、断线、锁屏、休眠或更新时自动恢复原有设置；
              重新在线后按偏好自动重开。仅影响读取系统代理的应用，curl/git、未启用系统代理的 Firefox 与 UDP 不在范围内。
            </p>
          </div>
          <div className="settings-helper-actions">
            <Popconfirm
              title="移除系统代理组件"
              description="会先恢复系统代理设置并停止常驻组件；下次开启时会重新安装。确定继续？"
              okText="移除"
              cancelText="取消"
              onConfirm={() => void removeHelper()}
            >
              <Button danger size="small" disabled={!canUninstall} loading={proxyBusy}>
                移除系统代理组件
              </Button>
            </Popconfirm>
          </div>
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
            tporter {version} · {platform}
          </span>
        </div>
      </Form>
    </div>
  )
}

function phaseLabel(state: SystemProxyState): string {
  switch (state.phase) {
    case 'active':
      return '系统代理已开启'
    case 'installing':
      return '安装组件中'
    case 'enabling':
      return '开启中'
    case 'restoring':
      return '恢复中'
    case 'pending':
      return state.desired ? '待连接' : '已关闭'
    case 'conflict':
      return '存在冲突'
    case 'error':
      return '异常'
    case 'unsupported':
      return '当前平台不支持'
    default:
      return '已关闭'
  }
}

function phaseTone(phase: SystemProxyState['phase']): string {
  if (phase === 'active') return 'ok'
  if (phase === 'conflict' || phase === 'error') return 'bad'
  if (phase === 'installing' || phase === 'enabling' || phase === 'restoring' || phase === 'pending') {
    return 'busy'
  }
  return 'idle'
}
