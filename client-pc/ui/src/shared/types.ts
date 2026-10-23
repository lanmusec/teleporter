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
  center: string
  deviceName: string
  socksListen: string
  preferredGateway: string
  udpEnabled: boolean
  autoStart: boolean
  closeToTray: boolean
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
  settings: AppSettings
  status: EngineStatus
  identity: IdentitySummary | null
  logs: LogEntry[]
  encryptionAvailable: boolean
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
  clearIdentity(): Promise<EngineStatus>
  getLogs(): Promise<LogEntry[]>
  updateSettings(patch: Partial<AppSettings>): Promise<AppSettings>
  quit(): Promise<void>
  copyText(text: string): Promise<void>
  onEvent(callback: (event: EngineEvent) => void): () => void
}
