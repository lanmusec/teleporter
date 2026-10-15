# overlink 部署说明

## 控制面（olreg + PostgreSQL + olrel，docker compose）

```bash
sudo deploy/up.sh
```

- 首次启动自动构建镜像、拉起 postgres 与 olreg，从日志提取 olreg PeerID 后渲染
  `data/olrel.yaml` 并启动 olrel；数据持久化在 `deploy/data/`（olreg 身份密钥、
  中继密钥、PG 数据卷）。
- 管理 API：`http://127.0.0.1:8090`（ACL：`POST /v1/acl`）；指标：
  `http://127.0.0.1:9101/metrics`。
- 生产环境请将 olreg/olrel 的 4001/4002 UDP 端口暴露到公网，并在 olrel 配置中
  确认 `region`；管理 API 与指标默认仅绑定本机。

## 网关（olgw，systemd，需 Linux）

```bash
install -m0755 bin/olgw /usr/local/bin/olgw
install -d /etc/overlink
cp configs/olgw.example.yaml /etc/overlink/olgw.yaml   # 按实际修改
cp deploy/systemd/olgw.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now olgw
```

- 单元文件通过 `AmbientCapabilities=CAP_NET_ADMIN` 授予 TUN/路由配置所需能力；
  需确保 `/dev/net/tun` 存在（`modprobe tun`）。
- olgw 需要能访问 olreg：`olreg_endpoints` 填 `<地址>/udp/<端口>/quic-v1/p2p/<PeerID>`。
- 网内设备访问对端虚拟段的两种方式：网关做主路由时设备默认网关指向它；
  旁路由时为设备/DHCP 下发 `对端虚拟段 → 网关` 静态路由（见设计文档 §3.3）。
- ACL 默认拒绝：用管理 API `POST /v1/acl` 逐条放行（源/目标虚拟段、协议、端口），
  网关数秒内自动同步生效；审计日志与指标见 olgw 日志与 `metrics_listen`。

## olreg / olrel systemd（非容器部署）

复制 `deploy/systemd/{olreg,olrel}.service`，配置 `/etc/overlink/{olreg,olrel}.yaml`
（参考 `configs/*.example.yaml`），`useradd --system overlink` 后即可启用。
