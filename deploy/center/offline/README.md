# teleporter center offline package

[English](README.md) | [简体中文](README.zh-CN.md)

This package contains **only the center**: `tcenter`, PostgreSQL, nginx/console,
and the optional Redis image. The relay (`trelay`) is deployed on a separate host
with the `teleporter-relay-<version>` package.

The target host does not need Internet access; it needs Docker and a current
Compose v2 (profiles are used for optional Redis).
`openssl` is required only when `up.sh` must generate a self-signed console
certificate.

## Contents

```text
images/            tcenter, postgres, nginx, redis (gzipped docker save output)
configs/           tcenter configuration used by Compose
nginx/             console site configuration (static dist + /v1 reverse proxy)
web/dist/          console build output
docker-compose.yml center-only Compose project (no trelay)
.env               Compose project name and optional console binds
up.sh              load images -> postgres/tcenter -> console
README.md          this file
README.zh-CN.md    Simplified Chinese version
```

## Deploy the center

```bash
tar xzf teleporter-center-*.tar.gz
cd teleporter-center-*
```

Before the first start:

1. Set `admin_password_hash` (recommended) or `admin_password` in
   `configs/tcenter.compose.yaml`. The package does not include a default
   administrator password. Generate the hash with:

   ```bash
   htpasswd -bnBC 10 "" 'your-password' | tr -d ':\n'
   ```

2. Set `admin_cookie_secure: true` when the console is served over TLS.
3. Set `enroll_endpoints` to the public center multiaddr(s), for example
   `/ip4/203.0.113.20/udp/4001/quic-v1` (without `/p2p`; the console appends the
   center PeerID).

Then start:

```bash
CENTER_PUBLIC_IP=203.0.113.20 ./up.sh
# or, for a DNS name:
CENTER_PUBLIC_ADDR=/dns4/center.example.com/udp/4001/quic-v1 ./up.sh
```

`up.sh` loads the images, generates a certificate if needed, starts PostgreSQL and
tcenter, waits for tcenter healthz, starts the console, and writes
`relay-bootstrap.env` with the version, `CENTER_PEER_ID`, and
`TCENTER_MULTIADDR`. If neither public-address variable is set, it detects a
source IPv4 address; loopback/unspecified results abort instead of writing an
invalid placeholder. On an existing deployment it refuses to start when the
`teleporter_pgdata` volume is present but `data/tcenter/tcenter.key` is missing;
copy the old identity directory first (or set `ALLOW_NEW_IDENTITY=1` only for a
deliberate new center).

The script uses Compose project name `teleporter` and explicit volume names
`teleporter_pgdata`/`teleporter_redisdata`. On an upgrade from the old combined
package this reuses the existing data. It removes an old local `trelay` container
before starting tcenter; relay traffic stays down until the relay package is
started on the relay host.

## Ports and exposure

| Port | Purpose | Exposure |
| --- | --- | --- |
| `4001/udp` | tcenter libp2p: relay/gateway/client registration and overlay control | Relays, gateways, and clients |
| `127.0.0.1:8443` | console HTTPS (`:8080` redirects) | local host by default; use SSH tunnel |
| `127.0.0.1:9101` | tcenter metrics | local host |
| `8090/tcp` | tcenter management HTTP | container network only; nginx `/v1` |

The relay port `4002/udp` is **not** part of this package. Open it only on the
relay host.

## Data

| Path | Contents |
| --- | --- |
| `data/tcenter/` | tcenter identity key and persistent state |
| `certs/` | console TLS certificate/key |
| `pgdata` volume | PostgreSQL data |
| `redisdata` volume | optional Redis data |

Preserve `data/`, `certs/`, `.env`, and manual configuration changes during an
upgrade. Copying `data/` alone does not migrate PostgreSQL; use a database
dump/restore for cross-host migration.

## Start the relay separately

Use the value from `relay-bootstrap.env` on the relay host:

```bash
TCENTER_MULTIADDR=/ip4/203.0.113.20/udp/4001/quic-v1/p2p/<center-peer-id> \
TRELAY_ANNOUNCE_ADDR=/ip4/198.51.100.10/udp/4002/quic-v1 \
./up.sh
```

The relay package is `teleporter-relay-<version>`. It registers itself with the
center; gateways and clients discover relays through the center. Start the center
first. The relay can retry registration while the center is unavailable, but it
does not serve relay traffic until it adopts the center relay policy. Copy
`relay-bootstrap.env` to the relay package; the relay checks its
`TELEPORTER_VERSION` against its own version and aborts on a mismatch.

After registration, verify the relay on the console **Relays** page. Keep center
and relay versions identical.

## Console exposure

By default the console binds to `127.0.0.1:8443`. For remote access, prefer:

```bash
ssh -L 8443:127.0.0.1:8443 <center-host>
```

To expose it directly, create `.env` with `CONSOLE_BIND_HTTP=80` and
`CONSOLE_BIND_HTTPS=443`, place a trusted certificate in `certs/`, set
`admin_cookie_secure: true`, and restrict the source network. Do not expose
`8090` or PostgreSQL.

## Multi-instance HA (Redis)

The package includes the `redis:7-alpine` image. Single-instance deployments use
the memory session backend and do not need it. For multiple tcenter instances:

```bash
docker compose --profile ha up -d redis
```

Configure every instance with the same PostgreSQL and Redis:

```yaml
tcenter:
  session_backend: redis
  redis:
    addr: redis:6379
    password: ""
    db: 0
    tls: false
```

Redis stores hashed session/rate-limit state only. Authentication fails closed
with `503 storage_unavailable` when Redis is unavailable. Multiple tcenter
instances still need your own load balancer and nginx upstream configuration.

## Upgrade

1. Stop the old center/combined stack during a maintenance window.
2. Unpack the new center package; copy the old `data/tcenter/` (especially
   `tcenter.key`), `certs/`, `.env`, and manual config changes into it. The
   package's `.env` is overwritten by extraction, so restore the old file after
   unpacking.
3. Run `FORCE_LOAD=1 ./up.sh` for the same version tag, or `./up.sh` for a new
   tag. Goose migrations run when tcenter starts.
4. Upgrade the relay package to the same version and restart the relay.
5. Confirm `/v1/healthz`, access grants, relay registration, and client rejoin.

The old combined package's PostgreSQL/Redis volumes are reused through explicit
volume names and project `teleporter`. Do not run `docker compose down -v` unless
you intend to delete all data. Do not run commands from the old combined package
directory after cutover: it uses the same project name and can stop or recreate
the new center. Cross-host migration requires a PostgreSQL dump/restore plus the
tcenter identity key.

## Uninstall

```bash
docker compose down       # containers stop; data/ and volumes remain
docker compose down -v    # also removes PostgreSQL/Redis volumes
docker rmi teleporter-tcenter:<version>
```

Relay data and images are removed on the relay host from the relay package.
