import type { Language } from './i18n'

export type { Language } from './i18n'

export type EngineState =
  | 'locked'
  | 'enrolling'
  | 'connecting'
  | 'online'
  | 'unauthorized'
  | 'error'
  | 'stopped'

export interface NetworkView {
  uid: number
  id: string
  name: string
  policy_revision: number
}

export interface RouteView {
  virtual_prefix: string
  network_uid: number
  gateway_peer?: string
  gateway_display_name?: string
  relay_addrs?: string[]
}

export interface AccessGrantView {
  id?: number
  name: string
  virtual_address: string
  real_address?: string
  /** Effective address reported by the local capture (real or virtual). */
  access_address?: string
  access_mode?: 'real' | 'virtual'
  network_uid: number
  gateway_peer?: string
  region?: string
  /** Another authorized access grant exposes the same real /32 on this device. */
  conflict?: boolean
  route_state?: 'pending' | 'active' | 'fallback' | 'unavailable'
  /** Local fallback reason, e.g. local_route_conflict or capture_unsupported. */
  reason?: string
}

export interface GatewayView {
  peer_id: string
  display_name?: string
  network_uid: number
  region?: string
  addrs?: string[]
  relay_addrs?: string[]
  forward_mode?: string
}

export interface EngineStatus {
  state: EngineState
  device_id?: number
  user_id?: number
  peer_id?: string
  credential_expires_at?: number
  virtual_ip?: string
  networks?: NetworkView[]
  routes?: RouteView[]
  access_grants?: AccessGrantView[]
  gateways?: GatewayView[]
  policy_revision?: number
  active_relay?: string
  active_relay_name?: string
  /** Full relay multiaddr -> center-managed display name. */
  relay_names?: Record<string, string>
  /** disabled | restarting | tun:<iface> | helper:<iface> */
  capture_state?: string
  last_error?: string
  /** Per-gateway relay data-channel state reported by the engine. */
  gateway_states?: GatewayDataState[]
  /** True when the engine is configured to use only the relay. */
  relay_only?: boolean
  traffic_up: number
  traffic_down: number
  /** Active access-grant /32 routes installed by the local helper. */
  access_grant_routes_real?: number
  /** Access grants reached through their virtual address (base overlay route). */
  access_grant_routes_virtual?: number
  /** Access grants whose real route fell back to the virtual address. */
  access_grant_route_fallbacks?: number
  /** Access grants the local helper could not provide a route for. */
  access_grant_route_failures?: number
  /** Access grants whose real /32 conflicts on this device. */
  access_grant_conflicts?: number
}

export type HelperPhase = 'unsupported' | 'not_installed' | 'starting' | 'ready' | 'error'

export interface HelperState {
  phase: HelperPhase
  endpoint?: string
  version?: string
  message?: string
}

export interface AppSettings {
  language: Language
  center: string
  deviceName: string
  autoStart: boolean
  closeToTray: boolean
  relayOnly: boolean
}

export interface IdentitySummary {
  center?: string
  deviceName: string
  deviceId?: number
  peerId?: string
  loggedIn: boolean
}

export interface LogEntry {
  at: number
  source: 'engine' | 'app'
  level: string
  message: string
}

export type GatewayDataPhase = 'connected' | 'retrying'

export interface GatewayDataState {
  peer_id: string
  state: GatewayDataPhase
  path?: 'direct' | 'relay'
  last_error?: string
  updated_at?: number
}

export const MAX_AUTO_RECONNECT_ATTEMPTS = 5

export type ReconnectPhase = 'idle' | 'connecting' | 'retrying' | 'failed'

export interface ReconnectState {
  phase: ReconnectPhase
  /** Number of automatic retries already scheduled or attempted. */
  attempt: number
  maxAttempts: number
  /** Epoch milliseconds of the next scheduled automatic retry. */
  nextRetryAt?: number
  /** Localized user-facing failure reason. */
  reason?: string
  failedAt?: number
  /** True when this device has not completed an online session yet. */
  initial?: boolean
}

export interface InitState {
  version: string
  platform: string
  defaultDeviceName: string
  settings: AppSettings
  status: EngineStatus
  reconnect: ReconnectState
  identity: IdentitySummary | null
  logs: LogEntry[]
  encryptionAvailable: boolean
  secureStorageDegraded: boolean
  helper: HelperState
}

export interface EnrollInput {
  center: string
  username: string
  password: string
  deviceName: string
}

export interface EngineEvent {
  event: string
  data: unknown
}

export interface TeleporterAPI {
  init(): Promise<InitState>
  enroll(input: EnrollInput): Promise<EngineStatus>
  unlock(): Promise<EngineStatus>
  lock(): Promise<EngineStatus>
  cancel(): Promise<EngineStatus>
  refresh(): Promise<EngineStatus>
  logout(): Promise<InitState>
  getLogs(): Promise<LogEntry[]>
  updateSettings(patch: Partial<AppSettings>): Promise<AppSettings>
  repairHelper(): Promise<HelperState>
  quit(): Promise<void>
  copyText(text: string): Promise<void>
  onEvent(callback: (event: EngineEvent) => void): () => void
}
