import { useState } from 'react'
import { Button, Tag, message } from 'antd'
import {
  ApiOutlined,
  ClockCircleOutlined,
  CloudServerOutlined,
  LaptopOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { CopyValue, PageHeader, StatusPill } from '../components'
import { expiry, remainingUntil, shortID } from '../format'
import type { EngineStatus, IdentitySummary } from '../../../src/shared/types'

interface Props {
  identity: IdentitySummary
  status: EngineStatus
  onRefresh: () => Promise<void>
}

export default function DevicePage({ identity, status, onRefresh }: Props) {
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

  const networks = status.networks ?? []
  const peerId = status.peer_id ?? identity.peerId ?? ''
  const deviceId = status.device_id ?? identity.deviceId
  const userId = status.user_id
  const expiresAt = status.credential_expires_at
  const networkHint = networks.length
    ? networks
        .slice(0, 2)
        .map((n) => n.name || n.id)
        .join(' · ')
    : '暂无网络授权'

  return (
    <div className="page page--device">
      <PageHeader
        eyebrow="This device"
        title="本机设备"
        description="设备身份独立于账号；同一账号可绑定多台设备并分别吊销。"
      />

      <div className="device-stats">
        <section className="device-stat">
          <div className="device-stat__top">
            <span>连接状态</span>
            <ApiOutlined />
          </div>
          <div className="device-stat__value device-stat__value--pill">
            <StatusPill state={status.state} />
          </div>
          <div className="device-stat__hint mono">{status.socks_addr ?? '本地代理未启动'}</div>
        </section>
        <section className="device-stat">
          <div className="device-stat__top">
            <span>凭据余量</span>
            <ClockCircleOutlined />
          </div>
          <div className="device-stat__value">{remainingUntil(expiresAt)}</div>
          <div className="device-stat__hint">{expiresAt ? `到期 ${expiry(expiresAt)}` : '尚未签发'}</div>
        </section>
        <section className="device-stat">
          <div className="device-stat__top">
            <span>覆盖网络</span>
            <CloudServerOutlined />
          </div>
          <div className="device-stat__value">
            {networks.length}
            <small>个网络</small>
          </div>
          <div className="device-stat__hint">{networkHint}</div>
        </section>
        <section className="device-stat">
          <div className="device-stat__top">
            <span>设备编号</span>
            <LaptopOutlined />
          </div>
          <div className="device-stat__value">
            {deviceId ? `#${deviceId}` : '—'}
            <small>{userId ? `用户 #${userId}` : '用户未知'}</small>
          </div>
          <div className="device-stat__hint">{identity.deviceName}</div>
        </section>
      </div>

      <div className="device-stack">
        <section className="panel device-card">
          <div className="device-card__lead">
            <div className="device-card__title">
              <div className="eyebrow">Identity</div>
              <h2>{identity.deviceName}</h2>
            </div>
            <div className="device-peer">
              <span className="kicker">PeerID</span>
              {peerId ? (
                <CopyValue value={peerId} display={shortID(peerId, 25)} />
              ) : (
                <span className="mono">—</span>
              )}
            </div>
          </div>
          <dl className="device-facts device-facts--identity">
            <div>
              <dt>设备 ID</dt>
              <dd className="mono">{deviceId ?? '—'}</dd>
            </div>
            <div>
              <dt>用户 ID</dt>
              <dd className="mono">{userId ?? '—'}</dd>
            </div>
            <div>
              <dt>中心</dt>
              <dd className="mono">{identity.center}</dd>
            </div>
          </dl>
        </section>

        <section className="panel device-card">
          <div className="device-card__lead">
            <div className="device-card__title">
              <div className="eyebrow">Credential</div>
              <h2>{expiresAt ? '短期设备凭据' : '未签发'}</h2>
            </div>
            <div className="device-card__actions">
              <Button icon={<ReloadOutlined />} loading={busy} onClick={() => void refresh()}>
                刷新凭据
              </Button>
            </div>
          </div>
          <dl className="device-facts device-facts--credential">
            <div>
              <dt>到期时间</dt>
              <dd>{expiry(expiresAt)}</dd>
            </div>
            <div>
              <dt>续签方式</dt>
              <dd>设备私钥签名，密码不参与</dd>
            </div>
            <div>
              <dt>存储</dt>
              <dd>Electron safeStorage（Keychain / DPAPI / Secret Service）</dd>
            </div>
          </dl>
        </section>
      </div>

      <div className="device-bottom">
        <section className="panel device-card">
          <div className="device-section-head">
            <div>
              <div className="eyebrow">Networks</div>
              <h2>凭据覆盖的网络</h2>
            </div>
            <span className="kicker">{networks.length} 个网络</span>
          </div>
          <div className="tag-row">
            {networks.map((n) => (
              <Tag key={n.uid} className="mono">
                {n.name || n.id} · #{n.uid}
              </Tag>
            ))}
            {!networks.length && <span className="kicker">—</span>}
          </div>
        </section>

        <aside className="device-revoke">
          <div className="eyebrow">Revoke</div>
          <h2>吊销设备</h2>
          <p>由中心管理员在控制台执行。退出登录请在左下角账户区操作，只清理本机密钥与凭据，不会吊销中心设备。</p>
        </aside>
      </div>
    </div>
  )
}
