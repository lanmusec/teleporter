import { useState } from 'react'
import { Button, Popconfirm, Tag, message } from 'antd'
import { DisconnectOutlined, ReloadOutlined } from '@ant-design/icons'
import { CopyValue, PageHeader, StatusPill } from '../components'
import { expiry, shortID } from '../format'
import type { EngineStatus, IdentitySummary } from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary
  status: EngineStatus
  onRefresh: () => Promise<void>
  onClearIdentity: () => Promise<void>
}

export default function DevicePage({ identity, status, onRefresh, onClearIdentity }: Props) {
  const [busy, setBusy] = useState(false)
  const refresh = async () => {
    setBusy(true)
    try {
      await onRefresh()
      message.success('凭据已刷新')
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const clear = async () => {
    setBusy(true)
    try {
      await onClearIdentity()
      message.success('已解除本机绑定')
    } catch (e) {
      message.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="This device"
        title="本机设备"
        description="设备身份独立于账号；同一账号可绑定多台设备并分别吊销。"
        actions={<StatusPill state={status.state} />}
      />
      <div className="device-grid">
        <section className="panel device-card">
          <div className="eyebrow">Identity</div>
          <h2>{identity.deviceName}</h2>
          <dl className="kv">
            <dt>PeerID</dt>
            <dd>{status.peer_id ? <CopyValue value={status.peer_id} /> : shortID(identity.peerId ?? '')}</dd>
            <dt>设备 ID</dt>
            <dd className="mono">{status.device_id ?? identity.deviceId ?? '—'}</dd>
            <dt>用户 ID</dt>
            <dd className="mono">{status.user_id ?? '—'}</dd>
            <dt>中心</dt>
            <dd className="mono kv--break">{identity.center}</dd>
          </dl>
        </section>
        <section className="panel device-card">
          <div className="eyebrow">Credential</div>
          <h2>{status.credential_expires_at ? '短期设备凭据' : '未签发'}</h2>
          <dl className="kv">
            <dt>到期时间</dt>
            <dd>{expiry(status.credential_expires_at)}</dd>
            <dt>续签方式</dt>
            <dd>设备私钥签名，密码不参与</dd>
            <dt>存储</dt>
            <dd>Electron safeStorage（Keychain / DPAPI / Secret Service）</dd>
          </dl>
          <div className="device-card__actions">
            <Button icon={<ReloadOutlined />} loading={busy} onClick={() => void refresh()}>
              刷新凭据
            </Button>
            <Popconfirm
              title="解除本机绑定？"
              description="设备密钥与凭据将从本机删除；网关将拒绝该设备的新连接。"
              okText="解除"
              cancelText="取消"
              onConfirm={() => void clear()}
            >
              <Button danger icon={<DisconnectOutlined />} loading={busy}>
                解除绑定
              </Button>
            </Popconfirm>
          </div>
        </section>
      </div>
      <section className="panel">
        <div className="eyebrow">Networks</div>
        <h2>凭据覆盖的网络</h2>
        <div className="tag-row">
          {(status.networks ?? []).map((n) => (
            <Tag key={n.uid} className="mono">
              {n.name || n.id} · #{n.uid}
            </Tag>
          ))}
          {!(status.networks ?? []).length && <span className="kicker">—</span>}
        </div>
      </section>
      <div className="notice notice--warn">
        <span>吊销</span>
        <p>
          设备吊销由中心管理员在控制台执行。吊销后本机凭据立即失效，需要重新绑定（会生成新的设备密钥）。
          本机的“解除绑定”只清除本地密钥，不会自动在中心吊销设备。
        </p>
      </div>
    </div>
  )
}
