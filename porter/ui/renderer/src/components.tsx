import type { ReactNode } from 'react'
import { Tag } from 'antd'
import type { EngineState } from '../../src/shared/types'
import type { MessageKey } from '../../src/shared/i18n'
import { shortID } from './format'
import { useI18n } from './i18n'

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className={`brand${compact ? ' brand--compact' : ''}`}>
      <span className="brand__mark" aria-hidden="true">
        <svg viewBox="0 0 40 40" role="img">
          <rect x="1" y="1" width="38" height="38" rx="9.5" fill="#12201C" />
          <rect x="1.5" y="1.5" width="37" height="37" rx="9" fill="none" stroke="#D7F2E9" strokeOpacity="0.1" />
          <g fill="none" stroke="#CFE8E0" strokeLinecap="round">
            <path d="M23.06 32.74A13.1 13.1 0 0 1 8.83 26.84" strokeWidth="1.4" strokeOpacity="0.62" />
            <path d="M7.26 23.06A13.1 13.1 0 0 1 13.16 8.83" strokeWidth="1.4" strokeOpacity="0.45" />
            <path d="M16.94 7.26A13.1 13.1 0 0 1 31.17 13.16" strokeWidth="1.4" strokeOpacity="0.8" />
            <path d="M32.74 16.94A13.1 13.1 0 0 1 26.84 31.17" strokeWidth="1.4" strokeOpacity="0.45" />
            <path d="M11.4 16.1Q20 14.4 28.6 16.1" strokeWidth="3.4" />
            <path d="M20 16.1V30" strokeWidth="3.4" />
          </g>
          <path
            d="M20 12.7l.95 2.45L23.4 16.1l-2.45.95L20 19.5l-.95-2.45L16.6 16.1l2.45-.95z"
            fill="#FFB44D"
          />
        </svg>
      </span>
      <span className="brand__text">
        <strong>tporter</strong>
        {!compact && <small>private proxy fabric</small>}
      </span>
    </div>
  )
}

export function SignalArt() {
  const { t } = useI18n()
  return (
    <svg className="signal-art" viewBox="0 0 520 360" role="img" aria-label={t('components.signalAria')}>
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

const stateKeys: Record<EngineState, MessageKey> = {
  locked: 'state.locked',
  enrolling: 'state.enrolling',
  connecting: 'state.connecting',
  online: 'state.online',
  unauthorized: 'state.unauthorized',
  error: 'state.error',
  stopped: 'state.stopped',
}

export function StatusPill({ state }: { state: EngineState }) {
  const { t } = useI18n()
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
      {stateKeys[state] ? t(stateKeys[state]) : state}
    </span>
  )
}

export function PeerTag({ id }: { id: string }) {
  return <Tag className="mono peer-tag">{shortID(id, 16)}</Tag>
}

export function CopyValue({
  value,
  label,
  display,
}: {
  value: string
  label?: string
  display?: string
}) {
  const { t } = useI18n()
  const copy = async () => {
    await window.teleporter.copyText(value)
  }
  const labelText = label ?? t('common.copy')
  return (
    <button type="button" className="copy-value" onClick={() => void copy()} title={labelText}>
      <span className="mono">{display ?? (value || '—')}</span>
      <span className="copy-value__hint">{labelText}</span>
    </button>
  )
}
