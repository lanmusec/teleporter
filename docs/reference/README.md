# Reference

[English](README.md) | [简体中文](README.zh-CN.md)

These pages describe the current stable contracts. When configuration keys, protocol versions, or metric names change, the code and the corresponding pages should be updated together.

| Page | Contents |
| --- | --- |
| [http-api.md](http-api.md) | tcenter management HTTP API, authentication, authorization, request/response fields, errors, and audit actions |
| [configuration.md](configuration.md) | YAML configuration options, defaults, and validation rules for tcenter/trelay/tgateway |
| [protocols.md](protocols.md) | libp2p protocols, capabilities, helper/engine protocols, state and journal versions, data frames |
| [metrics.md](metrics.md) | Prometheus metrics, health/status endpoints, and key diagnostic fields |
| [cli.md](cli.md) | Executables, command-line arguments, tcenter admin/recovery commands |

## Contract principles

- Server configuration and overlay state use strict decoding; unknown fields fail instead of being silently ignored.
- The protocol versions of the center, gateway, client, and helper are hard-cut contracts; older versions are explicitly rejected.
- The API does not retain aliases for old fields; removed paths such as `/targets` and `/tokens` have no compatibility layer.
- Addresses, PeerIDs, tokens, and passwords in the documentation are placeholders; do not use them directly in production.
