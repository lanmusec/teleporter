import { Alert, Button, Tag } from 'antd'
import {
  ApiOutlined,
  CloudServerOutlined,
  DisconnectOutlined,
  LinkOutlined,
  ReloadOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons'
import { CopyValue, PageHeader, StatusPill } from '../components'
import { bytes, expiry, shortID } from '../format'
import { useI18n } from '../i18n'
import { systemProxyStatusText } from '../../../src/shared/system-proxy'
import { tunPhaseText, tunPhaseTone, tunWarningText } from '../../../src/shared/tun-status'
import type {
  EngineStatus,
  SystemProxyState,
  TrafficMode,
  TunState,
} from '../../../src/shared/types'

interface Props {
  status: EngineStatus
  mode: TrafficMode
  tun: TunState
  systemProxy: SystemProxyState
  traffic: { up: number; down: number; rateUp: number; rateDown: number }
  onConnect: () => Promise<void>
  onDisconnect: () => Promise<void>
  onRefresh: () => Promise<void>
}

export default function HomePage({
  status,
  mode,
  tun,
  systemProxy,
  traffic,
  onConnect,
  onDisconnect,
  onRefresh,
}: Props) {
  const { t, language } = useI18n()
  const online = status.state === 'online'
  const networks = status.networks ?? []
  const gateways = status.gateways ?? []
  const busy = status.state === 'connecting' || status.state === 'enrolling'
  const tunActive = mode === 'tun' && tun.phase === 'active'
  const showTunIssue =
    mode === 'tun' &&
    tun.phase !== 'active' &&
    tun.phase !== 'disabled' &&
    Boolean(tun.message)

  return (
    <div className="page">
      <PageHeader
        eyebrow="Connection home"
        title={online ? t('home.titleOnline') : t('home.titleOffline')}
        description={
          online && mode === 'tun'
            ? t('home.descTunOnline')
            : online
              ? t('home.descOnline')
              : t('home.descOffline')
        }
        actions={
          <>
            <StatusPill state={status.state} />
            {online ? (
              <Button icon={<DisconnectOutlined />} onClick={() => void onDisconnect()}>
                {t('home.disconnect')}
              </Button>
            ) : (
              <Button type="primary" loading={busy} icon={<LinkOutlined />} onClick={() => void onConnect()}>
                {t('home.connect')}
              </Button>
            )}
            <Button icon={<ReloadOutlined />} onClick={() => void onRefresh()}>
              {t('home.refreshCredential')}
            </Button>
          </>
        }
      />

      {status.last_error && (
        <div className="notice notice--warn">
          <span>{t('home.lastError')}</span>
          <p>{status.last_error}</p>
        </div>
      )}

      <section className={`mode-strip mode-strip--${mode}`}>
        <div className="mode-strip__copy">
          <div className="eyebrow">{t('home.modeTitle')}</div>
          <div className="mode-strip__title">
            <span>{mode === 'tun' ? t('trafficMode.tun') : t('trafficMode.proxy')}</span>
            {mode === 'tun' && (
              <span className={`status-pill is-${tunPhaseTone(tun.phase)}`}>
                <span className="status-pill__dot" />
                {tunPhaseText(tun.phase, language)}
              </span>
            )}
          </div>
          <p>{mode === 'tun' ? t('home.modeDescriptionTun') : t('home.modeDescriptionProxy')}</p>
          <span className="kicker">{t('home.modeSwitchHint')}</span>
        </div>
        <div className="mode-strip__facts">
          {mode === 'tun' ? (
            <>
              <div className="mode-fact">
                <span className="kicker">{t('home.gateways')}</span>
                <span className="mode-fact__value">
                  {t('home.tunCaptured', { count: tun.egressCidrs?.length ?? 0 })}
                </span>
              </div>
              {tun.interfaceName && (
                <div className="mode-fact">
                  <span className="kicker">{t('settings.tunInterface')}</span>
                  <span className="mode-fact__value mono">{tun.interfaceName}</span>
                </div>
              )}
              {tun.dnsAddr && (
                <div className="mode-fact">
                  <span className="kicker">{t('settings.tunDns')}</span>
                  <span className="mode-fact__value mono">{tun.dnsAddr}</span>
                </div>
              )}
              {tun.fakeIpCidr && (
                <div className="mode-fact">
                  <span className="kicker">{t('settings.tunFakeIp')}</span>
                  <span className="mode-fact__value mono">{tun.fakeIpCidr}</span>
                </div>
              )}
              {!tunActive && <span className="kicker">{t('trafficMode.proxyPaused')}</span>}
            </>
          ) : (
            <div className="mode-fact">
              <span className="kicker">{t('settings.systemProxyTitle')}</span>
              <span className="mode-fact__value">
                {systemProxyStatusText(systemProxy, language)}
              </span>
            </div>
          )}
        </div>
        {showTunIssue && (
          <Alert
            className="mode-strip__alert"
            type={tun.phase === 'conflict' || tun.phase === 'error' ? 'error' : 'warning'}
            showIcon
            message={tun.message}
          />
        )}
        {mode === 'tun' && (tun.warnings?.length ?? 0) > 0 && (
          <div className="mode-strip__warnings">
            <span className="kicker">{t('home.tunWarningsTitle')}</span>
            <ul>
              {(tun.warnings ?? []).map((warning) => (
                <li key={`${warning.code}:${warning.detail ?? ''}`}>
                  {tunWarningText(warning, language)}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      <section className="home-hero">
        <div className="home-hero__proxy">
          <div className="eyebrow">Local proxies</div>
          {status.socks_addr ? (
            <>
              <div className="proxy-address">
                <span className="kicker">SOCKS5</span>
                <CopyValue value={status.socks_addr} label={t('common.copyAddress')} />
              </div>
              {status.http_addr && (
                <div className="proxy-address">
                  <span className="kicker">HTTP / CONNECT</span>
                  <CopyValue value={status.http_addr} label={t('common.copyAddress')} />
                </div>
              )}
            </>
          ) : (
            <div className="home-hero__empty">{t('home.proxyNotStarted')}</div>
          )}
          <p className="kicker">
            {t('home.proxyHint')}
            {mode === 'proxy' &&
              systemProxy.desired &&
              t('home.systemProxyNote', { status: systemProxyStatusText(systemProxy, language) })}
          </p>
        </div>
        <div className="home-hero__signal" aria-hidden="true">
          <svg viewBox="0 0 220 80">
            <path d="M8 56h44l22-34 26 46 26-34 30 22h56" fill="none" stroke="#0B6B5F" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
            <circle cx="208" cy="56" r="7" fill={online ? '#0B6B5F' : '#B26A00'} />
          </svg>
          <div className="kicker">{online ? 'direct / relay healthy' : 'standby'}</div>
        </div>
      </section>

      <div className="metric-grid">
        <article className="metric-card">
          <CloudServerOutlined />
          <div className="metric-card__label">{t('home.networks')}</div>
          <div className="metric-card__value">{networks.length}</div>
          <div className="kicker">{networks.map((n) => n.name || n.id).join(' · ') || '—'}</div>
        </article>
        <article className="metric-card">
          <ApiOutlined />
          <div className="metric-card__label">{t('home.gateways')}</div>
          <div className="metric-card__value">{gateways.length}</div>
          <div className="kicker">
            {gateways.length
              ? t('home.preferredGateway', { id: shortID(gateways[0].peer_id, 10) })
              : '—'}
          </div>
        </article>
        <article className="metric-card">
          <ThunderboltOutlined />
          <div className="metric-card__label">{t('home.traffic')}</div>
          <div className="metric-card__value metric-card__value--sm">
            {bytes(traffic.up)} <span>/</span> {bytes(traffic.down)}
          </div>
          <div className="kicker">
            ↑ {bytes(traffic.rateUp)}/s · ↓ {bytes(traffic.rateDown)}/s
          </div>
        </article>
        <article className="metric-card">
          <div className={`credential-dot${online ? ' is-ok' : ''}`} />
          <div className="metric-card__label">{t('home.credential')}</div>
          <div className="metric-card__value metric-card__value--sm">
            {expiry(status.credential_expires_at, language)}
          </div>
          <div className="kicker">{t('home.credentialHint')}</div>
        </article>
      </div>

      <section className="panel">
        <div className="panel-head">
          <div>
            <div className="eyebrow">Gateway directory</div>
            <h2>{t('home.gatewayTitle')}</h2>
          </div>
        </div>
        {gateways.length === 0 ? (
          <div className="empty-state">{t('home.gatewayEmpty')}</div>
        ) : (
          <div className="gateway-list">
            {gateways.map((g) => (
              <div className="gateway-row" key={g.peer_id}>
                <div className="gateway-row__id">
                  <span className="signal-dot" />
                  <div>
                    <div className="mono">{shortID(g.peer_id, 20)}</div>
                    <span className="kicker">
                      {t('home.gatewayNetwork', {
                        uid: g.network_uid,
                        version: g.version || 'unknown',
                      })}
                    </span>
                  </div>
                </div>
                <div className="gateway-row__egress">
                  {(g.egress_cidrs ?? []).length ? (
                    (g.egress_cidrs ?? []).map((c) => (
                      <Tag className="mono" key={c}>
                        {c}
                      </Tag>
                    ))
                  ) : (
                    <span className="kicker">{t('home.noEgress')}</span>
                  )}
                </div>
                <span className="kicker">
                  {(g.relay_addrs ?? []).length ? t('home.relayReserved') : t('home.direct')}
                  {g.latency_ms ? ` · ${g.latency_ms} ms` : ''}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {mode === 'tun' ? (
        <div className="notice">
          <span>{t('home.tunLimitsTitle')}</span>
          <p>{t('home.tunLimitsBody')}</p>
        </div>
      ) : (
        <div className="notice">
          <span>{t('home.boundaryTitle')}</span>
          <p>{t('home.boundaryBody')}</p>
        </div>
      )}
    </div>
  )
}
