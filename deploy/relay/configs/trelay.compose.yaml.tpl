trelay:
  listen:
    - /ip4/0.0.0.0/udp/4002/quic-v1
  identity_key: /var/lib/teleporter/trelay.key
  tcenter_endpoints:
    - /dns4/tcenter/udp/4001/quic-v1/p2p/__TCENTER_PEER__
  register_interval: 30s
  # region 与配额由中心下发（PUT /v1/relays/config），本地不再配置
  log:
    level: info
