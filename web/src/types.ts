export interface Network {
  id: string
  name: string
  nodes: number
  created_at: string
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

// ---- Auth / teams (T1) ----

export type TeamRole = 'owner' | 'admin' | 'operator' | 'viewer'
export type DeploymentMode = 'saas' | 'private'
export type TeamKind = 'personal' | 'org'
export type Restriction = 'email_unverified' | 'password_change_required'

export interface AuthMethods {
  methods: string[]
  signup_enabled: boolean
  mail_enabled: boolean
  reset_enabled: boolean
  deployment_mode: DeploymentMode
  // T3：企业 OIDC 登录（后端未启用时缺省）。
  oidc?: {
    enabled: boolean
    label: string
    start_url: string
  }
}

export interface AuthUser {
  id: number
  username: string
  email?: string
  email_verified: boolean
  must_change_password: boolean
  // T2：/v1/auth/me 返回；缺失时按未启用处理。
  totp_enabled?: boolean
}

export interface Team {
  id: number
  name: string
  kind: TeamKind
  role: TeamRole
}

// login 返回 {user, active_team}；me 额外返回 teams；switch-team 与 me 同形。
export interface AuthResponse {
  user: AuthUser
  teams?: Team[]
  active_team: Team
}

export interface LoginPayload {
  email_or_username: string
  password: string
  totp?: string
  recovery_code?: string
}

export interface TeamMember {
  user_id: number
  username: string
  email?: string
  role: TeamRole
  joined_at?: string
  disabled?: boolean
}

export interface PrivateUser {
  id: number
  username: string
  email?: string
  role: TeamRole
  disabled: boolean
  email_verified?: boolean
  must_change_password?: boolean
  totp_enabled?: boolean
}

// ---- T2: invites / API tokens / audit / TOTP ----

export interface TeamInvite {
  id: number | string
  role: TeamRole
  uses_left: number
  expires_at: string
  created_by?: number
  created_by_username?: string
  created_at: string
}

export interface CreateInvitePayload {
  role: 'admin' | 'operator' | 'viewer'
  uses?: number
  ttl_sec?: number
}

export interface APIToken {
  id: number | string
  name: string
  created_at: string
  last_used_at?: string
  expires_at?: string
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

export interface TOTPSetup {
  secret: string
  otpauth_url: string
  recovery_codes: string[]
}
