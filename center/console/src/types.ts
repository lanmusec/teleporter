export interface Network {
  id: string
  name: string
  nodes: number
  created_at: string
  owner_user_id?: number
  owner_username?: string
  // admin = 系统管理员（全网络可写）；owner = 网络所有者；member = 只读成员。
  access?: NetworkAccess
}

export type NetworkAccess = 'admin' | 'owner' | 'member'

export interface NetworkMember {
  user_id: number
  username: string
  added_by?: string | number
  added_at: string
}

export interface GwNode {
  peer_id: string
  network_uid?: number
  addrs: string[] | null
  relay_addrs: string[] | null
  egress_cidrs: string[] | null
  proxy_enabled: boolean
  proxy_protocol: string
  version: string
  last_seen: string
  config_revision: number
  applied_config_revision: number
  restart_pending: boolean
}

// 目标型代理 ACL：NetworkUID 由后端填充，控制台只编辑目标字段。
export interface ProxyRule {
  id: number
  network_uid?: number
  dest_cidr: string
  protocol: 'tcp' | 'udp'
  ports: string
  enabled: boolean
}

export interface Relay {
  peer_id: string
  addrs: string[] | null
  region: string
  max_reservations: number
  last_seen: string
}

export interface Healthz {
  status: string
  version: string
  revision: number
  peer_id?: string
  enroll_endpoints?: string[]
}

export interface Token {
  id: string
  // 新契约：network 为组网 slug，created_by_username 为签发者用户名。
  // 旧后端可能只返回 network_uid/created_by，前端降级展示。
  network?: string
  network_uid?: number
  expires_at: string
  uses_left: number
  used_by: string[] | null
  created_by?: number
  created_by_username?: string
  created_at: string
}

export interface KnownPeer {
  peer_id: string
  network: string
  first_enrolled_at: string
}

export interface NodeConfig {
  egress_cidrs: string[] | null
  renew_interval_sec: number
  proxy_max_streams: number
  proxy_idle_timeout_sec: number
  proxy_udp_enabled: boolean
  region: string
  max_reservations: number
  circuit_duration_sec: number
  circuit_data_bytes: number
}

export interface NodeConfigOverride {
  egress_cidrs?: string[]
  renew_interval_sec?: number
  proxy_max_streams?: number
  proxy_idle_timeout_sec?: number
  proxy_udp_enabled?: boolean
  region?: string
  max_reservations?: number
  circuit_duration_sec?: number
  circuit_data_bytes?: number
}

// PC 客户端设备（GET /v1/devices，admin）。
export interface ClientDevice {
  id: number
  user_id: number
  username?: string
  peer_id: string
  name: string
  platform: string
  status: 'active' | 'revoked'
  created_at: string
  last_seen_at: string
  revoked_at?: string | null
}

export interface RelayConfig {
  region: string
  max_reservations: number
  circuit_duration_sec: number
  circuit_data_bytes: number
}

// ---- 单租户认证 ----

export type UserRole = 'admin' | 'user'
export type Restriction = 'password_change_required'

export interface AuthUser {
  id: number
  username: string
  role: UserRole
  must_change_password: boolean
}

export interface AuthResponse {
  user: AuthUser
}

export interface LoginPayload {
  username: string
  password: string
}

// 系统管理员用户管理视图（GET /v1/users）。
export interface AdminUser {
  id: number
  username: string
  role: UserRole
  disabled: boolean
  must_change_password: boolean
  created_at: string
  last_login_at?: string | null
}

export interface AuditEvent {
  id: number | string
  at: string
  actor: string
  actor_user_id?: number
  roles?: string[]
  method: string
  action: string
  target: string
  detail?: unknown
  ip?: string
}
