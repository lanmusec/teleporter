import { useEffect, useState } from 'react'
import { Alert, Button, Tag } from 'antd'
import {
  CloudServerOutlined,
  DisconnectOutlined,
  FileTextOutlined,
  LinkOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { CopyValue, StatusPill } from '../components'
import { bytes, remainingUntil, shortID, timeOf } from '../format'
import { useI18n } from '../i18n'
import type {
  EngineStatus,
  HelperState,
  ReconnectState,
  RouteView,
} from '../../../src/shared/types'

interface Props {
  status: EngineStatus
  reconnect: ReconnectState
  helper: HelperState
  traffic: { up: number; down: number; rateUp: number; rateDown: number }
  onConnect: () => Promise<void>
  onDisconnect: () => Promise<void>
  onCancel: () => Promise<void>
  onRefresh: () => Promise<void>
  onViewLogs: () => void
}

export default function HomePage({
  status,
  reconnect,
  helper,
  traffic,
  onConnect,
  onDisconnect,
  onCancel,
  onRefresh,
  onViewLogs,
}: Props) {
  const { t, language } = useI18n()
  const online = status.state === 'online'
  const networks = status.networks ?? []
  const routes = status.routes ?? []
  const accessGrants = status.access_grants ?? []
  const gateways = status.gateways ?? []
  const relayNames = status.relay_names ?? {}
  const busy = status.state === 'connecting' || status.state === 'enrolling'
  const capture = captureLabel(status.capture_state, t)
  const reconnectActive = reconnect.phase !== 'idle'
  const helperProblem =
    online &&
    helper.phase !== 'ready' &&
    helper.phase !== 'starting' &&
    (!status.capture_state || status.capture_state === 'disabled')
  const networkName = (uid: number) => networks.find((n) => n.uid === uid)?.name || `#${uid}`
  const relayLabel =
    status.active_relay_name || (status.active_relay ? shortID(status.active_relay, 24) : '—')
  const unreachableGateways = online
    ? (status.gateway_states ?? []).filter((state) => state.state === 'retrying')
    : []
  const unreachablePeers = new Set(unreachableGateways.map((state) => state.peer_id))
  const unreachableNames = unreachableGateways.map((state) => {
    const gateway = (status.gateways ?? []).find((item) => item.peer_id === state.peer_id)
    return gateway?.display_name || shortID(state.peer_id, 16)
  })
  const unreachableNetworks = new Set(
    (status.gateways ?? [])
      .filter((gateway) => unreachablePeers.has(gateway.peer_id))
      .map((gateway) => gateway.network_uid),
  )
  const gatewayDown = online && unreachableGateways.length > 0
  const gatewayPaths = (status.gateway_states ?? [])
    .map((state) => state.path)
    .filter((path): path is 'direct' | 'relay' => path === 'direct' || path === 'relay')
  const directPaths = gatewayPaths.filter((path) => path === 'direct').length
  const dataPath =
    directPaths > 0
      ? t('home.pathDirect', { direct: directPaths, total: gatewayPaths.length })
      : gatewayPaths.length > 0
        ? t('home.pathRelay')
        : '—'

  const [now, setNow] = useState(() => Date.now())
  const [cancelling, setCancelling] = useState(false)
  useEffect(() => {
    if (reconnect.phase !== 'retrying' || !reconnect.nextRetryAt) return
    setNow(Date.now())
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [reconnect.phase, reconnect.nextRetryAt])
  const retrySeconds = reconnect.nextRetryAt
    ? Math.max(0, Math.ceil((reconnect.nextRetryAt - now) / 1000))
    : 0
  const cancel = async () => {
    setCancelling(true)
    try {
      await onCancel()
    } finally {
      setCancelling(false)
    }
  }

  return (
    <div className="page page--home">
      {reconnectActive ? (
        <ReconnectHero
          status={status}
          reconnect={reconnect}
          capture={capture}
          relayLabel={relayLabel}
          seconds={retrySeconds}
          cancelling={cancelling}
          onCancel={cancel}
          onConnect={onConnect}
          onViewLogs={onViewLogs}
        />
      ) : (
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
                <span
                  className="conn-meta__value"
                  title={status.active_relay_name ? status.active_relay : undefined}
                >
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
              <div className="conn-meta">
                <span className="kicker">{t('home.dataPath')}</span>
                <span className="conn-meta__value">{dataPath}</span>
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
      )}

      {gatewayDown && (
        <div className="notice notice--warn gateway-notice">
          <span>{t('home.gatewayUnreachable')}</span>
          <p>{t('home.gatewayUnreachableBody', { names: unreachableNames.join(' · ') })}</p>
          <button type="button" className="gateway-notice__action" onClick={onViewLogs}>
            {t('home.failedViewLogs')}
          </button>
        </div>
      )}

      {status.last_error && !reconnectActive && (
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
          {gatewayDown ? (
            <span className="kicker gateway-note">
              {t('home.gatewayUnreachableCount', { count: unreachableGateways.length })}
            </span>
          ) : (
            !online && <span className="kicker">{t('home.resourcesOffline')}</span>
          )}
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
                    {unreachableNetworks.has(grant.network_uid) && (
                      <Tag color="orange">{t('home.gatewayUnreachable')}</Tag>
                    )}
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
                    {unreachablePeers.has(g.peer_id) && (
                      <Tag color="orange">{t('home.gatewayUnreachable')}</Tag>
                    )}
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

function ReconnectHero({
  status,
  reconnect,
  capture,
  relayLabel,
  seconds,
  cancelling,
  onCancel,
  onConnect,
  onViewLogs,
}: {
  status: EngineStatus
  reconnect: ReconnectState
  capture: string
  relayLabel: string
  seconds: number
  cancelling: boolean
  onCancel: () => Promise<void>
  onConnect: () => Promise<void>
  onViewLogs: () => void
}) {
  const { t, language } = useI18n()
  const failed = reconnect.phase === 'failed'
  const waiting = reconnect.phase === 'retrying'
  const inFlight = reconnect.phase === 'connecting' && reconnect.attempt > 0
  const tone = failed ? 'bad' : 'busy'
  const statusLabel = failed
    ? t('home.failedStatus')
    : waiting
      ? t('home.retryStatus')
      : inFlight
        ? t('home.retryStatus')
        : t('state.connecting')
  const title = failed
    ? t('home.failedTitle')
    : waiting || inFlight
      ? reconnect.initial
        ? t('home.retryInitialTitle')
        : waiting
          ? t('home.retryTitle')
          : t('home.retryInFlightTitle')
      : t('home.connectingTitle')
  const lastConnection = status.virtual_ip
    ? t('home.retryLast', { vip: status.virtual_ip, relay: relayLabel })
    : ''
  const progressText = inFlight
    ? t('home.retryInFlight', { attempt: reconnect.attempt })
    : t('home.connectingStage')

  return (
    <section
      className={`conn-hero is-${failed ? 'failed' : waiting ? 'retrying' : 'connecting'}`}
    >
      <div className="conn-hero__main">
        <div className="conn-hero__badges">
          <StatusPill state={status.state} label={statusLabel} tone={tone} />
          <span className="conn-capture">
            <i />
            {capture}
          </span>
        </div>
        <h1>
          {title}
          {!failed && !waiting ? <span className="conn-spinner" aria-hidden="true" /> : null}
        </h1>

        {failed ? (
          <div className="conn-failure">
            <span className="conn-failure__icon">!</span>
            <div className="conn-failure__text">
              <strong>
                {reconnect.attempt > 0
                  ? t('home.failedSummary', { attempt: reconnect.attempt })
                  : t('home.failedSummaryNoRetry')}
              </strong>
              <span title={reconnect.reason}>
                {reconnect.reason || t('error.unknown')}
                {reconnect.failedAt ? ` · ${t('home.failedTime', { time: timeOf(reconnect.failedAt, language) })}` : ''}
              </span>
            </div>
          </div>
        ) : waiting ? (
          <div className="conn-retry">
            <span className="conn-retry__countdown">
              <b>{seconds}</b>
              <small>s</small>
            </span>
            <div className="conn-retry__text">
              <strong>
                {t('home.retryAttempt', { attempt: reconnect.attempt })} ·{' '}
                {t('home.retryCountdown', { seconds })}
              </strong>
              {reconnect.reason && <span title={reconnect.reason}>{reconnect.reason}</span>}
            </div>
            <button type="button" className="conn-retry__link" onClick={() => void onConnect()}>
              {t('home.retryNow')}
            </button>
          </div>
        ) : (
          <div className="conn-progress">
            <span className="conn-progress__track" />
            <span>{progressText}</span>
          </div>
        )}

        {inFlight && reconnect.reason && (
          <div className="conn-last">{t('home.retryReason', { reason: reconnect.reason })}</div>
        )}
        {!failed && !waiting && !inFlight && (
          <div className="conn-hero__meta">
            <div className="conn-meta">
              <span className="kicker">{t('home.virtualIp')}</span>
              <span className="conn-meta__value">{status.virtual_ip || t('home.vipPending')}</span>
            </div>
            <div className="conn-meta">
              <span className="kicker">{t('home.activeRelay')}</span>
              <span className="conn-meta__value">
                {relayLabel !== '—' ? relayLabel : t('home.relayPending')}
              </span>
            </div>
            <div className="conn-meta">
              <span className="kicker">revision</span>
              <span className="conn-meta__value mono">{status.policy_revision ?? '—'}</span>
            </div>
          </div>
        )}
        {lastConnection && <div className="conn-last">{lastConnection}</div>}
      </div>
      <div className="conn-hero__side">
        <div className="conn-hero__actions">
          {failed ? (
            <>
              <Button type="primary" icon={<LinkOutlined />} onClick={() => void onConnect()}>
                {t('home.failedReconnect')}
              </Button>
              <Button icon={<FileTextOutlined />} onClick={onViewLogs}>
                {t('home.failedViewLogs')}
              </Button>
            </>
          ) : (
            <Button loading={cancelling} onClick={() => void onCancel()}>
              {reconnect.phase === 'connecting' && reconnect.attempt === 0
                ? t('home.connectingCancel')
                : t('home.retryStop')}
            </Button>
          )}
        </div>
      </div>
    </section>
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
