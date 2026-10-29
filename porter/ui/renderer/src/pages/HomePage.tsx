import { Alert, Button, Tag } from 'antd'
import {
  CloudServerOutlined,
  DisconnectOutlined,
  LinkOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { CopyValue, StatusPill } from '../components'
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
  const helperProblem =
    online &&
    helper.phase !== 'ready' &&
    helper.phase !== 'starting' &&
    (!status.capture_state || status.capture_state === 'disabled')
  const networkName = (uid: number) => networks.find((n) => n.uid === uid)?.name || `#${uid}`
  const relayLabel =
    status.active_relay_name || (status.active_relay ? shortID(status.active_relay, 24) : '—')

  return (
    <div className="page page--home">
      <section className={`conn-hero${online ? ' is-online' : ''}`}>
        <div className="conn-hero__main">
          <div className="conn-hero__badges">
            <StatusPill state={status.state} />
          </div>
          <h1>{online ? t('home.titleOnline') : t('home.titleOffline')}</h1>
          <div className="conn-hero__meta">
            <div className="conn-meta">
              <span className="kicker">{t('home.virtualIp')}</span>
              {status.virtual_ip ? (
                <CopyValue value={status.virtual_ip} label={t('common.copyAddress')} />
              ) : (
                <span className="conn-meta__value">—</span>
              )}
            </div>
            <div className="conn-meta">
              <span className="kicker">{t('home.activeRelay')}</span>
              <span className="conn-meta__value" title={status.active_relay_name ? status.active_relay : undefined}>
                {relayLabel}
              </span>
            </div>
            <div className="conn-meta">
              <span className="kicker">revision</span>
              <span className="conn-meta__value mono">{status.policy_revision ?? 0}</span>
            </div>
            <div className="conn-meta">
              <span className="kicker">{t('settings.capture')}</span>
              <span className="conn-meta__value mono">{capture}</span>
            </div>
          </div>
        </div>
        <div className="conn-hero__side">
          <div className="conn-hero__actions">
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
          </div>
        </div>
      </section>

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

      <section className="stat-strip">
        <div className="stat-cell">
          <span className="kicker">{t('home.networks')}</span>
          <span className="stat-cell__value">{networks.length}</span>
          <span className="stat-cell__sub">{networks.map((n) => n.name || n.id).join(' · ') || '—'}</span>
        </div>
        <div className="stat-cell">
          <span className="kicker">{t('home.routes')}</span>
          <span className="stat-cell__value">{routes.length}</span>
          <span className="stat-cell__sub">
            {gateways.length} {t('home.gateways')}
          </span>
        </div>
        <div className="stat-cell">
          <span className="kicker">{t('home.traffic')}</span>
          <span className="stat-cell__value mono">
            {bytes(traffic.up)} / {bytes(traffic.down)}
          </span>
          <span className="stat-cell__sub">
            ↑ {bytes(traffic.rateUp)}/s · ↓ {bytes(traffic.rateDown)}/s
          </span>
        </div>
        <div className="stat-cell">
          <span className="kicker">{t('home.credential')}</span>
          <span className="stat-cell__value stat-cell__value--sm">
            <span className={`credential-dot${online ? ' is-ok' : ''}`} />
            {remainingUntil(status.credential_expires_at, Date.now(), language)}
          </span>
          <span className="stat-cell__sub">{t('home.credentialHint')}</span>
        </div>
      </section>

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

      <details className="panel panel--details">
        <summary>
          <div>
            <div className="eyebrow">{t('home.diagnostics')}</div>
            <h2>{t('home.routesTitle')}</h2>
          </div>
          <span className="kicker">
            {t('home.gateways')} · {gateways.length} · {t('home.routes')} · {routes.length}
          </span>
        </summary>
        <div className="detail-section">
          <h3>{t('home.gateways')}</h3>
          {gateways.length === 0 ? (
            <div className="empty-state empty-state--compact">{t('home.gatewaysEmpty')}</div>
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
                        <Tag className={name ? undefined : 'mono'} key={relay} title={name ? relay : undefined}>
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
        </div>
        <div className="detail-section">
          <h3>{t('home.routes')}</h3>
          <p className="kicker panel-details__hint">{t('home.routesHint')}</p>
          {routes.length === 0 ? (
            <div className="empty-state empty-state--compact">{t('home.routesEmpty')}</div>
          ) : (
            <div className="gateway-list">
              {routes.map((route) => (
                <RouteRow
                  key={`${route.network_uid}:${route.virtual_prefix}`}
                  route={route}
                  network={networkName(route.network_uid)}
                  t={t}
                />
              ))}
            </div>
          )}
        </div>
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
