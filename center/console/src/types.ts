export interface Network {
  id: string
  name: string
  nodes: number
  created_at: string
  // T4-B1：网络独立虚拟段放置；空/缺失 = legacy 网络（不可 peering）。
  vnet_placement?: string
}

// ---- T4-B1: vnet placement / peering ----

export interface VnetPlacementUsed {
  cidr: string
  network_id: string
  network_name: string
}

export interface VnetPlacementOverview {
  space: string
  prefix: number
  used: VnetPlacementUsed[]
  free: string[]
  suggested: string
}

export type PeeringStatus = 'pending' | 'active' | 'rejected' | 'revoked'

export interface PeeringNetworkRef {
  id: string
  name: string
  vnet_placement?: string
}

export interface PeeringTeamRef {
  id: number
  name: string
}

// 团队维度视角：internal=同团队；outgoing=本团队发起；incoming=对端团队发起。
export type PeeringDirection = 'incoming' | 'outgoing' | 'internal'

// 网络维度 peering：peer 为对端网络（兼容 B1）；peer_team/peer_network 为
// T4-B2 显式字段，旧后端可能缺省（消费方需回退 peer）。
export interface Peering {
  id: number
  peer: PeeringNetworkRef
  peer_team?: PeeringTeamRef
  peer_network?: PeeringNetworkRef
  status: PeeringStatus
  created_at: string
  updated_at: string
  requested_by: number
  approved_by: number
}

// 团队维度 peering：local_network 为当前团队一侧，peer_* 为当前团队视角对端
// （T4-B2；网络 id 仅在团队内唯一，双方同名 slug 时须使用显式字段区分）。
// 旧后端/旧行可能缺省 local_network/peer_*，前端回退 network_a/network_b。
export interface TeamPeering {
  id: number
  direction: PeeringDirection
  local_network?: PeeringNetworkRef
  network_a: PeeringNetworkRef
  network_b: PeeringNetworkRef
  peer_team?: PeeringTeamRef
  peer_network?: PeeringNetworkRef
  status: PeeringStatus
  created_at: string
  updated_at: string
  requested_by: number
  approved_by: number
}

// 发起互联：target_team_id 省略或等于当前团队 = 同团队；不同团队 = 跨团队（仅 owner）。
export interface CreatePeeringPayload {
  target_network: string
  target_team_id?: number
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
  // T4：平台管理员标记；仅 saas 部署存在，缺失时按非管理员处理。
  platform_admin?: boolean
}

export interface Team {
  id: number
  name: string
  kind: TeamKind
  role: TeamRole
}

// login 返回 {user, active_team}（可能省略 teams）；me 额外返回 teams；switch-team 与 me 同形。
// 平台管理员可能没有任何可用团队：此时 active_team 为 null。
export interface AuthResponse {
  user: AuthUser
  teams?: Team[]
  active_team: Team | null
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
  // T4：平台审计额外返回 scope / team_id（团队审计缺省 team）。
  scope?: string
  team_id?: number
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

// ---- T4: platform console ----

export interface PlatformOverview {
  users: number
  teams: number
  networks: number
  nodes: number
  suspended_teams: number
  platform_admins: number
}

export interface PlatformUser {
  id: number
  username: string
  email: string
  email_verified: boolean
  disabled: boolean
  must_change_password: boolean
  totp_enabled: boolean
  platform_admin: boolean
  created_at: string
  last_login_at?: string | null
}

export interface PlatformTeamRef {
  id: number
  name: string
  kind: TeamKind
  role: TeamRole
  suspended: boolean
  network_count: number
  member_count: number
}

export interface PlatformUserDetail {
  user: PlatformUser
  teams: PlatformTeamRef[]
  platform_admin: boolean
}

export interface PlatformTeam {
  id: number
  name: string
  slug: string
  kind: TeamKind
  suspended: boolean
  suspended_at?: string | null
  suspended_reason: string
  member_count: number
  network_count: number
  owner_username: string
}

export interface PlatformTeamMember {
  user_id: number
  username: string
  email: string
  role: TeamRole
  joined_at: string
  disabled: boolean
}

export interface PlatformNetwork {
  id: string
  name: string
  created_at: string
  config_revision: number
}

export interface PlatformTeamDetail {
  team: PlatformTeam
  members: PlatformTeamMember[]
  networks: PlatformNetwork[]
}

export interface PlatformAdmin {
  user_id: number
  username: string
  email: string
  created_at: string
  granted_by: number
}

export interface PlatformStepUpResult {
  status: string
  verified_at: string
  expires_at: string
}
