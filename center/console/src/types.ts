export interface Network {
  id: string
  name: string
  nodes: number
  created_at: string
  owner_user_id?: number
  owner_username?: string
  // admin = system administrator (write access network-wide); owner = network owner; member = read-only member.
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
  display_name?: string
  addrs: string[] | null
  relay_addrs: string[] | null
  version: string
  last_seen: string
}

export interface OverlayMapping {
  real_prefix: string
  virtual_prefix: string
  // real = shared directly between sites; virtual = center-derived mapping.
  mode?: 'real' | 'virtual'
  conflict_group?: string
}

export interface OverlayGateway {
  peer_id: string
  display_name?: string
  region?: string
  relay_addrs?: string[] | null
  // access-grant-real-v1 / site-mesh-v1 / site-mesh-virtual-v1.
  capabilities?: string[]
  forward_mode?: string
  mappings: OverlayMapping[]
  last_seen?: string
}

export interface OverlayClient {
  device_id: number
  user_id?: number
  username?: string
  device_name?: string
  peer_id: string
  virtual_ip: string
  platform?: string
  app_version?: string
  last_seen?: string
}

export interface NetworkOverlay {
  network_uid: number
  revision: number
  gateways: OverlayGateway[]
  clients: OverlayClient[]
  online_clients: number
}

// One LAN access grant. The virtual /32 is derived by the center from the
// gateway real-prefix mapping. Every user joined to the network can reach an
// enabled grant.
export interface OverlayAccessGrantPermission {
  protocol?: string
  ports?: string
}

export interface OverlayAccessGrant {
  id?: number
  name: string
  real_prefix: string
  virtual_prefix?: string
  // Owner gateway/site. Missing on a legacy access grant that could not be resolved.
  gateway_peer_id?: string
  gateway_display_name?: string
  region?: string
  site_online?: boolean
  conflict?: boolean
  conflict_group?: string
  recommended_mode?: 'real' | 'virtual' | 'unavailable'
  recommended_address?: string
  unavailable_reason?: string
  permissions: OverlayAccessGrantPermission[]
  enabled: boolean
}

export interface Relay {
  peer_id: string
  addrs: string[] | null
  region: string
  display_name?: string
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

export interface GatewayInvite {
  id: string
  network: string
  display_name?: string
  created_by?: number
  created_by_username?: string
  created_at: string
  expires_at: string
}

export interface KnownPeer {
  peer_id: string
  network_uid?: number
  display_name?: string
  first_enrolled_at: string
}

// PC client device (GET /v1/users/:user_id/devices, admin only).
export interface ClientDevice {
  id: number
  user_id: number
  peer_id: string
  name: string
  platform: string
  status: 'active' | 'revoked'
  online: boolean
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

// ---- Single-tenant authentication ----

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

// System administrator user-management view (GET /v1/users).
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
