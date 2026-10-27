# teleporter control-plane offline package

[English](README.md) | [简体中文](README.zh-CN.md)

A self-contained control-plane deployment package (tcenter registry + trelay
relay + PostgreSQL + console). The target host **does not need Internet access**
and needs only Docker and the compose plugin; using a self-signed certificate
also requires `openssl`.

## Contents

```
images/            Four images (gzipped `docker save` output): teleporter (tcenter+trelay binaries), postgres, nginx, redis (for the HA profile; up.sh loads it when detected)
configs/           tcenter/trelay configuration (used by compose)
nginx/             Console site configuration (static hosting of web/dist + same-origin reverse proxy of /v1 to tcenter)
web/dist/          Console frontend build output
docker-compose.yml Offline orchestration (image references pinned to this package's version, no build section)
up.sh              One command: load images → start postgres/tcenter → render trelay configuration → trelay + console
```

## Deployment

```bash
# Target host (the tar.gz can be deleted after extraction)
tar xzf teleporter-control-*.tar.gz
cd teleporter-control-*
# First configure the administrator password source as described below, then start for the first time
./up.sh
```

- Data persistence: tcenter/trelay identity keys and the generated relay
  configuration are in `data/` in this directory; PostgreSQL data is in the
  `pgdata` volume and Redis in the `redisdata` volume. For upgrade/migration,
  preserve `data/`, `certs/`, `.env`, and manually modified configuration;
  migrating PostgreSQL across hosts requires an additional database
  export/restore and cannot be done by copying `data/` alone.
- Ports (bound to the local host only by default, see docker-compose.yml):
  - `4001/udp` tcenter libp2p: gateway/client registration and overlay control
    (open to gateways and clients)
  - `4002/udp` trelay: mandatory overlay relay data plane (open to gateways and
    clients)
  - `127.0.0.1:8443` console HTTPS (`:8080` 301 redirect), `127.0.0.1:9101`
    metrics
- **HTTPS certificate**: when `certs/` has no certificate, `up.sh` automatically
  generates a **self-signed certificate** (`certs/server.crt` + `server.key`,
  with the local IP in the SAN; add `CERT_EXTRA_IPS=<public IP>` to include the
  public address in the SAN). In production, you can place your own certificate
  (overwrite the files with the same names) and then run
  `docker compose up -d --force-recreate console`. Browsers require a manual
  trust exception the first time they access a self-signed certificate.
- Remote console access: `ssh -L 8443:127.0.0.1:8443 root@<host>`, then open
  `https://127.0.0.1:8443` in a browser.
  To expose the console directly to the public/private network: create `.env` in
  this directory with `CONSOLE_BIND_HTTP=80` and `CONSOLE_BIND_HTTPS=443`, and
  run `docker compose up -d console`; it then listens on
  `https://<host-public-IP>/` (HTTP redirects automatically); **administrator
  configuration must be completed before exposure**.
- The console is the only management entry point (`/v1` is reverse-proxied
  same-origin by nginx; 8090 is not exposed to the host). Before the first
  start, you must configure `admin_password_hash` (or `admin_password`, for
  development only) and `admin_cookie_secure: true` in
  `configs/tcenter.compose.yaml` (for generation, see deploy/README.md in the
  repository); otherwise tcenter exits fail-closed and `up.sh` cannot complete.
  Administrators create other users in the console; network owners can add
  existing users as read-only members.
- Overlay gateways are installed from the separate `deploy/gateway/` package;
  the client installer package is built by the scripts in
  `../../../porter/README.md` (Linux/macOS/Windows can be packaged; the Windows
  NSIS installer registers the capture service and the MSI installs/repairs it
  through UAC on first use). Legacy tgateway/PC clients are incompatible with the
  overlay-only tcenter; see `../../../docs/operations/upgrade.md` for upgrade and
  rollback.
- The console uses access grants (AccessGrant) to configure allowed users,
  targets, and protocols/ports; the underlying ACL defaults to deny, and proxy
  ACLs are not converted automatically. Devices are managed/revoked on the
  console's "Devices" page.

## Multi-instance HA (Redis)

The offline package includes the `redis:7-alpine` image
(`images/redis-7-alpine.tar.gz`); when `up.sh` detects the file, it also runs
`docker load` (older packages without this file skip it, and single-instance use
is unaffected). When multiple tcenter instances share sessions/rate limiting
(all instances must share the same PostgreSQL):

```bash
docker compose --profile ha up -d redis      # works offline (the image was already loaded by up.sh)
# Enable in each tcenter's configs/tcenter.compose.yaml (identical on all instances):
#   session_backend: redis
#   redis: {addr: redis:6379}
```

By default, the offline package runs only one tcenter; multiple instances require
you to orchestrate them yourself (separate ports/data directories per instance)
and to point the nginx upstream at all instances; see the HA section of
`../../README.md` in the repository. When Redis is unavailable, authentication
returns 503 `storage_unavailable` (fail-closed; no fallback to memory).

## Upgrade

After extracting a new offline package version, copy the old package's `data/`
directory over the new package directory (overwrite the new package's `data/`
with the old package's `data/`, or extract directly in the new package directory
while keeping `data/`), then run `FORCE_LOAD=1 ./up.sh`—images with the same version
tag require a forced reload (`FORCE_LOAD=1`), while a different version tag can
use `./up.sh` directly; compose rebuilds containers with the new images, and PG
migrations run automatically. Be sure to keep this directory's `.env` (e.g.
`CONSOLE_BIND_HTTP/HTTPS`), the manual configuration in
`configs/tcenter.compose.yaml` (e.g. `admin_password_hash`,
`admin_cookie_secure`), and `certs/` (self-signed or your own certificate; it is
not in the package, do not delete it); re-extracting overwrites package-provided
files such as `configs/tcenter.compose.yaml` (back up manual configuration before
upgrading and restore it after extraction). `.env` and `certs/` are not in the
package and are not overwritten.

> **Compatibility change**: the new tcenter no longer supports registration or
> proxy ACLs from legacy proxy gateways/clients. Before switching production,
> you must back up and migrate real prefixes and overlay ACLs according to
> `../../../docs/operations/upgrade.md`, and confirm that legacy clients have
> been taken offline.

## Uninstall

`cd teleporter-control-* && docker compose down`
(tcenter/trelay identities and generated configuration remain in `data/`;
PostgreSQL and Redis data remain in the `pgdata` and `redisdata` volumes.
`docker compose down` does not remove volumes; use `docker compose down -v` to
remove them. To remove the images, use `docker rmi teleporter:<version>`.)
