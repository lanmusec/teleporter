import type { Language } from './i18n'
import type { TrafficMode, TrafficModeState, TunState } from './tun'

export type { TrafficMode, TrafficModeState, TunPhase, TunReason, TunState, TunWarning } from './tun'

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

export interface GatewayView {
  peer_id: string
  network_uid: number
  addrs?: string[]
  relay_addrs?: string[]
  egress_cidrs?: string[]
  version?: string
  latency_ms?: number
}

export interface EngineStatus {
  state: EngineState
  socks_addr?: string
  http_addr?: string
  device_id?: number
  user_id?: number
  peer_id?: string
  credential_expires_at?: number
  networks?: NetworkView[]
  gateways?: GatewayView[]
  last_error?: string
  traffic_up: number
  traffic_down: number
}

export interface AppSettings {
  /** 客户端界面语言；托盘和主进程提示同步使用。 */
  language: Language
  center: string
  deviceName: string
  socksListen: string
  httpListen: string
  preferredGateway: string
  udpEnabled: boolean
  autoStart: boolean
  closeToTray: boolean
  /** 用户对系统代理的意图；只能通过 app:set-system-proxy 写入。 */
  systemProxyEnabled: boolean
  /** 设备接入模式；默认代理，只能通过 app:set-traffic-mode 写入。 */
  trafficMode: TrafficMode
  /** 本地 DNS 无法解析时是否交给网关解析。 */
  tunDnsFallback: boolean
  /** 强制由网关解析的内网后缀，已规范化为小写且不含前导点。 */
  tunDnsSuffixes: string[]
}

export type SystemProxyPhase =
  | 'unsupported'
  | 'disabled'
  | 'pending'
  | 'installing'
  | 'enabling'
  | 'active'
  | 'restoring'
  | 'error'
  | 'conflict'
  | 'suppressed'

export interface SystemProxyState {
  desired: boolean
  phase: SystemProxyPhase
  message?: string
  helperVersion?: string
  httpAddr?: string
  socksAddr?: string
}

export interface IdentitySummary {
  center: string
  deviceName: string
  deviceId?: number
  peerId?: string
}

export interface LogEntry {
  at: number
  source: 'engine' | 'app'
  level: string
  message: string
}

export interface InitState {
  version: string
  platform: string
  /** 首次绑定/重新登录时预填的设备名（来自本机主机名）。 */
  defaultDeviceName: string
  settings: AppSettings
  status: EngineStatus
  identity: IdentitySummary | null
  logs: LogEntry[]
  encryptionAvailable: boolean
  systemProxy: SystemProxyState
  tun: TunState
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
  refresh(): Promise<EngineStatus>
  logout(): Promise<InitState>
  getLogs(): Promise<LogEntry[]>
  updateSettings(patch: Partial<AppSettings>): Promise<AppSettings>
  setTrafficMode(mode: TrafficMode): Promise<TrafficModeState>
  uninstallTunHelper(): Promise<TunState>
  setSystemProxy(enabled: boolean): Promise<SystemProxyState>
  uninstallSystemProxyHelper(): Promise<SystemProxyState>
  quit(): Promise<void>
  copyText(text: string): Promise<void>
  onEvent(callback: (event: EngineEvent) => void): () => void
}
