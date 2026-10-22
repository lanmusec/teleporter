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

export interface Vnet {
  real_subnet: string
  vnet_cidr: string
  gateway_vip: string
}

export interface GwNode {
  peer_id: string
  network: string
  addrs: string[] | null
  relay_addrs: string[] | null
  reachable_subnets: string[] | null
  vnets: Vnet[] | null
  version: string
  last_seen: string
  config_revision: number
  applied_config_revision: number
  restart_pending: boolean
}

export interface Route {
  vnet_cidr: string
  real_subnet: string
  peer_id: string
  network: string
}

export interface AclRule {
  id: number
  network: string
  source_vnet: string
  dest_vnet: string
  protocol: string
  ports: string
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
  reachable_subnets: string[] | null
  renew_interval_sec: number
  tun_mtu: number
  mss_clamp: boolean
  datapath_enabled: boolean
  region: string
  max_reservations: number
  circuit_duration_sec: number
  circuit_data_bytes: number
}

export interface NodeConfigOverride {
  reachable_subnets?: string[]
  renew_interval_sec?: number
  tun_mtu?: number
  mss_clamp?: boolean
  datapath_enabled?: boolean
  region?: string
  max_reservations?: number
  circuit_duration_sec?: number
  circuit_data_bytes?: number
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
