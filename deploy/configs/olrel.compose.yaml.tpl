olrel:
  listen:
    - /ip4/0.0.0.0/udp/4002/quic-v1
  identity_key: /var/lib/overlink/olrel.key
  olreg_endpoints:
    - /dns4/olreg/udp/4001/quic-v1/p2p/__OLREG_PEER__
  region: default
  register_interval: 30s
  log:
    level: info
