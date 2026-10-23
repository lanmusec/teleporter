trelay:
  listen:
    - /ip4/0.0.0.0/udp/4002/quic-v1
  identity_key: /var/lib/teleporter/trelay.key
  tcenter_endpoints:
    - /dns4/tcenter/udp/4001/quic-v1/p2p/__TCENTER_PEER__
  register_interval: 30s
  # 公网/NAT 部署：取消注释并填写对外可达地址（云 EIP 必须填写）；
  # 留空时上报非 loopback 监听地址，全部为 loopback 则启动失败。
  # announce_addrs:
  #   - /ip4/203.0.113.10/udp/4002/quic-v1
  # region 与配额由中心下发（PUT /v1/relays/config），本地不再配置
  log:
    level: info
