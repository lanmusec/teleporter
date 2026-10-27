# Documentation

[English](README.md) | [简体中文](README.zh-CN.md)

This directory is organized around "what the current code can do, how to deploy
it, and how to operate it," not by historical phase or document type.
Documentation follows the current code, sample configurations, and deployment
scripts; historical designs and spike records are no longer maintained and can
be found in git history.

Every document in this directory has an English default version and a Simplified
Chinese counterpart with the `.zh-CN.md` suffix.

## Reading Paths

| Goal | Suggested order |
| --- | --- |
| Learn about the project for the first time | [architecture.md](architecture.md) → [deployment/README.md](deployment/README.md) |
| Deploy the center/relay/gateway/client | [deployment/README.md](deployment/README.md) → corresponding subpage |
| Daily operations and troubleshooting | [operations/README.md](operations/README.md) |
| Look up API/configuration/protocols/metrics | [reference/README.md](reference/README.md) |
| Modify code or run tests | [development/README.md](development/README.md) |

## Contents

| Path | Contents |
| --- | --- |
| [architecture.md](architecture.md) | Components, topology, data paths, address and grant models, failure recovery, security boundaries, limitations |
| [deployment/](deployment/README.md) | Deployment and configuration entry points for the center, relay, gateway, and client |
| [operations/](operations/README.md) | Upgrade/rollback, troubleshooting, security, and backup |
| [reference/](reference/README.md) | HTTP API, configuration, protocols, metrics, command line |
| [development/](development/README.md) | Repository layout, builds, code boundaries, testing, and CI |

## Documentation Next to the Code

The following documents are kept alongside specific code or deployment artifacts
as detailed references for their respective areas:

- [`../deploy/README.md`](../deploy/README.md): center/relay compose/systemd, offline packages, HA.
- [`../deploy/gateway/README.md`](../deploy/gateway/README.md): `tgateway` installation and multi-site.
- [`../deploy/center/offline/README.md`](../deploy/center/offline/README.md): center offline package on the target machine.
- [`../deploy/relay/offline/README.md`](../deploy/relay/offline/README.md): relay offline package on the target machine.
- [`../porter/README.md`](../porter/README.md): client build and packaging.
- [`../porter/nethelper/README.md`](../porter/nethelper/README.md): privileged helper and conduit.
- [`../porter/ui/README.md`](../porter/ui/README.md): Electron development, helper elevation, logs.
- [`../test/overlay/README.md`](../test/overlay/README.md): isolated E2E scripts and security constraints.

## Maintenance Conventions

- When configuration keys, protocol versions, metric names, or HTTP routes
  change, update the corresponding pages in `reference/`.
- When deployment scripts or platform support change, update `deployment/` and
  the platform table in the root `../README.md`.
- Do not write real passwords, password hashes, invitation tokens, device keys,
  or production database connection strings in the documentation.
- Hosts, subnets, PeerIDs, and passwords in examples are all placeholders.
