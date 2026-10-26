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
import { bytes, remainingUntil, shortID } from '../format'
import { useI18n } from '../i18n'
import type { EngineStatus, HelperState, RouteView } from '../../../src/shared/types'

interface Props {
  status: EngineStatus
  helper: HelperState
  traffic: { up: number; down: number; rateUp: number; rateDown: number }
  onConnect: () => Promise<void>
  onDisconnect: () => Promise<void>
  onRefresh: () => Promise<void>
}

export default function HomePage({ status, helper, traffic, onConnect, onDisconnect, onRefresh }: Props) {
  const { t, language } = useI18n()
  const online = status.state === 'online'
  const networks = status.networks ?? []
  const routes = status.routes ?? []
  const accessGrants = status.access_grants ?? []
  const gateways = status.gateways ?? []
  const relayNames = status.relay_names ?? {}
  const busy = status.state === 'connecting' || status.state === 'enrolling'
  const capture = captureLabel(status.capture_state, t)
  const captureOn = Boolean(
    status.capture_state && status.capture_state !== 'disabled' && status.capture_state !== 'restarting',
  )
  const helperProblem =
    online &&
    helper.phase !== 'ready' &&
    helper.phase !== 'starting' &&
    (!status.capture_state || status.capture_state === 'disabled')
  const networkName = (uid: number) => networks.find((n) => n.uid === uid)?.name || `#${uid}`

  return (
    <div className="page">
      <PageHeader
        eyebrow="Overlay connection"
        title={online ? t('home.titleOnline') : t('home.titleOffline')}
        description={online ? t('home.descOnline') : t('home.descOffline')}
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

      {helperProblem && (
        <Alert
          type={helper.phase === 'error' ? 'error' : 'warning'}
          showIcon
          message={t('home.helperIssue')}
          description={helper.message || t('home.helperHint')}
        />
      )}

      <section className="mode-strip mode-strip--tun">
        <div className="mode-strip__copy">
          <div className="eyebrow">{t('home.noDefaultRoute')}</div>
          <div className="mode-strip__title">
            <span>{status.virtual_ip || '—'}</span>
            <span className={`status-pill is-${captureOn ? 'ok' : 'idle'}`}>
              <span className="status-pill__dot" />
              {capture}
            </span>
          </div>
          <p>{online ? t('home.descOnline') : t('home.descOffline')}</p>
        </div>
        <div className="mode-strip__facts">
          <div className="mode-fact">
            <span className="kicker">{t('home.virtualIp')}</span>
            {status.virtual_ip ? (
              <CopyValue value={status.virtual_ip} label={t('common.copyAddress')} />
            ) : (
              <span className="mode-fact__value">—</span>
            )}
          </div>
          <div className="mode-fact">
            <span className="kicker">{t('home.activeRelay')}</span>
            <span
              className="mode-fact__value"
              title={status.active_relay_name ? status.active_relay : undefined}
            >
              {status.active_relay_name || (status.active_relay ? shortID(status.active_relay, 24) : '—')}
            </span>
          </div>
          <div className="mode-fact">
            <span className="kicker">revision</span>
            <span className="mode-fact__value mono">{status.policy_revision ?? 0}</span>
          </div>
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
          <div className="metric-card__label">{t('home.routes')}</div>
          <div className="metric-card__value">{routes.length}</div>
          <div className="kicker">{(status.gateways ?? []).length} {t('home.gateways')}</div>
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
            {remainingUntil(status.credential_expires_at, Date.now(), language)}
          </div>
          <div className="kicker">{t('home.credentialHint')}</div>
        </article>
      </div>

      <section className="panel">
        <div className="panel-head">
          <div>
            <div className="eyebrow">Accessible resources</div>
            <h2>{t('home.accessibleResourcesTitle')}</h2>
          </div>
        </div>
        {accessGrants.length === 0 ? (
          <div className="empty-state">{t('home.accessibleResourcesEmpty')}</div>
        ) : (
          <div className="gateway-list">
            {accessGrants.map((grant) => {
              const access = grant.access_address || grant.virtual_address
              const mode =
                grant.access_mode === 'real'
                  ? t('home.accessibleResourceModeReal')
                  : grant.access_mode === 'virtual'
                    ? t('home.accessibleResourceModeVirtual')
                    : t('home.accessibleResourcePending')
              return (
                <div
                  className="gateway-row"
                  key={`${grant.network_uid}:${grant.id ?? grant.virtual_address}`}
                >
                  <div className="gateway-row__id">
                    <LinkOutlined className="signal-icon" />
                    <div>
                      <div>{grant.name}</div>
                      <span className="kicker">
                        {networkName(grant.network_uid)}
                        {grant.region ? ` · ${grant.region}` : ''}
                      </span>
                    </div>
                  </div>
                  <div className="gateway-row__egress">
                    <Tag className="mono">{access}</Tag>
                    <Tag color={grant.access_mode === 'real' ? 'green' : undefined}>{mode}</Tag>
                    {grant.route_state === 'fallback' && (
                      <Tag color="orange" title={grant.reason}>
                        {t('home.accessibleResourceFallback')}
                      </Tag>
                    )}
                    {grant.route_state === 'unavailable' && (
                      <Tag color="red" title={grant.reason}>
                        {t('home.accessibleResourceUnavailable')}
                      </Tag>
                    )}
                    {grant.conflict && <Tag color="red">{t('home.accessibleResourceConflict')}</Tag>}
                    {grant.virtual_address !== access && (
                      <span className="kicker">
                        {t('home.accessibleResourceVirtual', { address: grant.virtual_address })}
                      </span>
                    )}
                    {grant.real_address && grant.real_address !== access && (
                      <span className="kicker">
                        {t('home.accessibleResourceReal', { address: grant.real_address })}
                      </span>
                    )}
                  </div>
                  <CopyValue value={access} label={t('common.copyAddress')} />
                </div>
              )
            })}
          </div>
        )}
      </section>

      <section className="panel">
        <div className="panel-head">
          <div>
            <div className="eyebrow">Relay-only gateways</div>
            <h2>{t('home.gateways')}</h2>
          </div>
        </div>
        {gateways.length === 0 ? (
          <div className="empty-state">{t('home.gatewaysEmpty')}</div>
        ) : (
          <div className="gateway-list">
            {gateways.map((g) => (
              <div className="gateway-row" key={g.peer_id}>
                <div className="gateway-row__id">
                  <span className="signal-dot" />
                  <div>
                    <div
                      className={g.display_name ? undefined : 'mono'}
                      title={g.display_name ? g.peer_id : undefined}
                    >
                      {g.display_name || shortID(g.peer_id, 20)}
                    </div>
                    <span className="kicker">
                      {t('home.routeNetwork', { uid: g.network_uid })}
                      {g.region ? ` · ${g.region}` : ''}
                    </span>
                  </div>
                </div>
                <div className="gateway-row__egress">
                  {(g.relay_addrs ?? []).map((relay) => {
                    const name = relayNames[relay]
                    return (
                      <Tag
                        className={name ? undefined : 'mono'}
                        key={relay}
                        title={name ? relay : undefined}
                      >
                        {t('home.relayTag', { name: name || shortID(relay, 18) })}
                      </Tag>
                    )
                  })}
                </div>
                <span className="kicker">{g.forward_mode || 'nat'}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      <details className="panel panel--details">
        <summary>
          <div>
            <div className="eyebrow">{t('home.diagnostics')}</div>
            <h2>{t('home.routesTitle')}</h2>
          </div>
          <span className="kicker">
            {t('home.routes')} · {routes.length}
          </span>
        </summary>
        <p className="kicker panel-details__hint">{t('home.routesHint')}</p>
        {routes.length === 0 ? (
          <div className="empty-state">{t('home.routesEmpty')}</div>
        ) : (
          <div className="gateway-list">
            {routes.map((route) => (
              <RouteRow key={`${route.network_uid}:${route.virtual_prefix}`} route={route} network={networkName(route.network_uid)} t={t} />
            ))}
          </div>
        )}
      </details>
    </div>
  )
}

function RouteRow({
  route,
  network,
  t,
}: {
  route: RouteView
  network: string
  t: (key: 'home.routeNetwork' | 'home.routeGateway', params?: Record<string, string | number>) => string
}) {
  return (
    <div className="gateway-row">
      <div className="gateway-row__id">
        <CloudServerOutlined className="signal-icon" />
        <div>
          <div className="mono">{route.virtual_prefix}</div>
          <span className="kicker">{network}</span>
        </div>
      </div>
      <div className="gateway-row__egress">
        {route.gateway_peer && (
          <Tag
            className={route.gateway_display_name ? undefined : 'mono'}
            title={route.gateway_display_name ? route.gateway_peer : undefined}
          >
            {t('home.routeGateway', {
              id: route.gateway_display_name || shortID(route.gateway_peer, 16),
            })}
          </Tag>
        )}
      </div>
      <span className="kicker">{route.relay_addrs?.length ? 'relay' : '—'}</span>
    </div>
  )
}

function captureLabel(
  capture: string | undefined,
  t: (key: 'home.captureHelper' | 'home.captureTun' | 'home.captureDisabled' | 'home.captureRestarting') => string,
): string {
  if (!capture || capture === 'disabled') return t('home.captureDisabled')
  if (capture === 'restarting') return t('home.captureRestarting')
  if (capture.startsWith('helper:')) return `${t('home.captureHelper')} · ${capture.slice(7)}`
  if (capture.startsWith('tun:')) return `${t('home.captureTun')} · ${capture.slice(4)}`
  return capture
}
