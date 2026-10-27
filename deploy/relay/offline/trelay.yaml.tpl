trelay:
  listen:
    - /ip4/0.0.0.0/udp/4002/quic-v1
  identity_key: /var/lib/teleporter/trelay.key
  tcenter_endpoints:
    - __TCENTER_MULTIADDR__
  register_interval: 30s
  announce_addrs:
    - __TRELAY_ANNOUNCE_ADDR__
  log:
    level: info
