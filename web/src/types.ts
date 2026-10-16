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
}
