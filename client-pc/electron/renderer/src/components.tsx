import type { ReactNode } from 'react'
import { Tag } from 'antd'
import type { EngineState } from '../../src/shared/types'
import { shortID } from './format'

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className={`brand${compact ? ' brand--compact' : ''}`}>
      <span className="brand__mark" aria-hidden="true">
        <svg viewBox="0 0 40 40" role="img">
          <rect x="2" y="2" width="36" height="36" rx="11" fill="#12201C" />
          <path d="M8 25h7l4-9 5 13 6-11" fill="none" stroke="#CFE8E0" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
          <circle cx="32" cy="15" r="3" fill="#B26A00" />
        </svg>
      </span>
      <span className="brand__text">
        <strong>Teleporter</strong>
        {!compact && <small>private proxy fabric</small>}
      </span>
    </div>
  )
}

export function SignalArt() {
  return (
    <svg className="signal-art" viewBox="0 0 520 360" role="img" aria-label="信号拓扑示意图">
      <defs>
        <linearGradient id="glow" x1="0" x2="1">
          <stop offset="0" stopColor="#0B6B5F" stopOpacity="0.16" />
          <stop offset="1" stopColor="#B26A00" stopOpacity="0.14" />
        </linearGradient>
      </defs>
      <rect x="1" y="1" width="518" height="358" rx="26" fill="url(#glow)" stroke="#0B6B5F" strokeOpacity="0.18" />
      <path d="M88 238h74l42-104 62 148 54-122 72 78" fill="none" stroke="#0B6B5F" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
      {[
        [88, 238],
        [162, 238],
        [204, 134],
        [266, 282],
        [320, 160],
        [392, 238],
      ].map(([x, y]) => (
        <circle key={`${x}-${y}`} cx={x} cy={y} r="9" fill="#F2F6F1" stroke="#0B6B5F" strokeWidth="3" />
      ))}
      <circle cx="438" cy="88" r="12" fill="#B26A00" />
      <circle cx="438" cy="88" r="24" fill="none" stroke="#B26A00" strokeOpacity="0.35" />
      <text x="56" y="72" className="signal-art__label">tcenter</text>
      <text x="338" y="320" className="signal-art__label">LAN egress</text>
      <text x="356" y="66" className="signal-art__label">client</text>
    </svg>
  )
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className="page-header">
      <div>
        <div className="eyebrow">{eyebrow}</div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="page-header__actions">{actions}</div>}
    </header>
  )
}

const stateLabels: Record<EngineState, string> = {
  locked: '未连接',
  enrolling: '绑定中',
  connecting: '连接中',
  online: '已连接',
  unauthorized: '需重新绑定',
  error: '异常',
  stopped: '已停止',
}

export function StatusPill({ state }: { state: EngineState }) {
  const tone =
    state === 'online'
      ? 'ok'
      : state === 'connecting' || state === 'enrolling'
        ? 'busy'
        : state === 'error' || state === 'unauthorized'
          ? 'bad'
          : 'idle'
  return (
    <span className={`status-pill is-${tone}`}>
      <span className="status-pill__dot" />
      {stateLabels[state] ?? state}
    </span>
  )
}

export function PeerTag({ id }: { id: string }) {
  return <Tag className="mono peer-tag">{shortID(id, 16)}</Tag>
}

export function CopyValue({ value, label }: { value: string; label?: string }) {
  const copy = async () => {
    await window.teleporter.copyText(value)
  }
  return (
    <button type="button" className="copy-value" onClick={() => void copy()} title="复制">
      <span className="mono">{value || '—'}</span>
      <span className="copy-value__hint">{label ?? '复制'}</span>
    </button>
  )
}
