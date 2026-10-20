export interface Network {
  id: string
  name: string
  nodes: number
  created_at: string
  vnet_segment?: string
}

export interface VnetSegment {
  id: number
  cidr: string
  owner_type: string
  owner_id: string
  parent_id?: number
  created_at: string
}

export interface VnetPool {
  pool: string
  segments: VnetSegment[]
  free: string[]
  suggestion: string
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
  network: string
  expires_at: string
  uses_left: number
  used_by: string[] | null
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
