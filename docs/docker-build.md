# Docker Build Guide

This guide covers building and running BDP server binaries as Docker images.
Images are produced by CI (GitHub Actions) from statically linked MUSL
binaries (cross-compiled via `cargo-zigbuild`) and packaged on a
`FROM scratch` base.

## Prerequisites

- Docker 24+ with BuildKit enabled (default since Docker 23)
- Docker Compose v2 (`docker compose`, not `docker-compose`)

## Runtime images

CI publishes one image per server binary to
`ghcr.io/psonet/bank-data-provider`. Tag suffix identifies the binary and,
for plaid/yapily, the devmode variant:

| Binary | Non-dev tag | Devmode tag |
|---|---|---|
| `plaid-server` | `vX.Y.Z-plaid-server` | `vX.Y.Z-dev-plaid-server` |
| `yapily-server` | `vX.Y.Z-yapily-server` | `vX.Y.Z-dev-yapily-server` |
| `mock-server` | `vX.Y.Z-mock-server` | — |

Pull and run:

```sh
docker pull ghcr.io/psonet/bank-data-provider:vX.Y.Z-mock-server
docker run --rm -p 8080:8080 -p 8081:8081 \
  -v ./my.conf:/config/override.conf \
  ghcr.io/psonet/bank-data-provider:vX.Y.Z-mock-server \
  -vv -c /config/override.conf
```

A mounted config is **required**: the `fingerprint` section has no defaults
anywhere, so a container started without one exits at boot naming the missing
key. That is deliberate — a placeholder endpoint would start cleanly and
fingerprint nothing. See the comment at the top of `docker/docker.conf` for the
shape of the section.

## Docker Compose

`docker-compose.yml` defines all three services with their port mappings.

```sh
docker compose up mock-server
```

Port assignments:

| Service | gRPC (host) | HTTP callback (host) | Container port |
|---|---|---|---|
| mock-server | 8080 | 8081 | 8080 / 8081 |
| yapily-server | 8082 | 8083 | 8080 / 8081 |
| plaid-server | 8084 | 8085 | 8080 / 8081 |

## Embedded configuration

Each image ships with a built-in docker config at `/etc/server/docker.conf`
(source: `docker/docker.conf`). The ENTRYPOINT loads it automatically:

```
ENTRYPOINT ["/usr/local/bin/server", "-vv", "-c", "/etc/server/docker.conf"]
```

This overlay changes three things from the embedded developer defaults:

| Setting | Embedded default | Docker override |
|---|---|---|
| gRPC / HTTP listen address | `[::1]` (loopback) | `[::]` (all interfaces) |
| Log level | error | info (`-vv`) |
| Store backend | in-memory | SQL (Postgres at `postgres:5432`) |

The docker-compose stack provides the Postgres instance the override points
at. For standalone `docker run`, supply your own Postgres and a custom
config (see below).

## Custom configuration

Override the docker defaults by mounting your own HOCON file and passing
it as the argument list (replaces the default ENTRYPOINT args):

```sh
docker run --rm \
  -p 8080:8080 -p 8081:8081 \
  -v ./my-override.conf:/config/override.conf:ro \
  ghcr.io/psonet/bank-data-provider:vX.Y.Z-mock-server \
  -vv -c /config/override.conf
```

## TEE and commitment settings

The embedded defaults are development settings: the all-zero sealing key
(allowed only for the mock), no registration, and the embedded
development KZG SRS. A production override sets `tee.sealing_key` (or
`tee.platform = "snp"`), `tee.deployment_registration_file`, and
`commitment.srs` pinned to the Ethereum KZG ceremony file; consent
records are sealed by default (`tee.store_envelope`, whose `epoch` rotates
the key), consents that can no longer produce data are deleted by the
retention janitor (`consent.retention`), and the instance heartbeat and
per-account sync lease run with their defaults. Every key
is documented in the [TEE Operations Guide](tee-operations.md) and its
appendix.

## Store persistence

The embedded config uses the SQL (Postgres) backend. All durable state
(consents, snapshots, commitment tree, sync heads, instance heartbeats)
lives in Postgres — the image itself is stateless and carries no writable
volume. Consent records are ciphertext (RFC-0010); every table carries a
`version` column used for compare-and-swap (RFC-0012), added in place on
first start after an upgrade. Ephemeral testing can override to
`type = "inmemory"` in a custom config.

See [RFC-0007](rfc/0007-remove-rocksdb-backend.md) for the removal
history of the RocksDB backend (replaced by SQL).

## Image details

| Property | Value |
|---|---|
| Base image | `FROM scratch` |
| Libc | MUSL, statically linked into the binary |
| Binary | Stripped release build, `x86_64-unknown-linux-musl` |
| Docker config | `/etc/server/docker.conf` (baked in from `docker/docker.conf`) |
| CA certificates | `/etc/ssl/certs/ca-certificates.crt` (copied from an Alpine staging stage) |
| Process user | UID 65534 (`nobody`) |
| Entrypoint | `/usr/local/bin/server -vv -c /etc/server/docker.conf` |

The images contain only the server binary, the embedded docker config, and
a CA bundle for TLS. No shell, no package manager, no OS userland.

## Build architecture

The `Dockerfile` at the repo root is a minimal packaging step — it expects
a prebuilt binary under `dist/${BIN_NAME}` and copies it into the runtime
image. The actual compilation happens outside Docker:

```mermaid
graph LR
    A[Ubuntu runner: cargo zigbuild --target x86_64-unknown-linux-musl] --> B[dist/*/bin]
    B --> C[docker build -t ... --build-arg BIN_NAME=...]
    C --> D[ghcr.io/psonet/bank-data-provider:...]
```

The reusable composite action `.github/actions/build-binaries` uses zig
(via `cargo-zigbuild`) as the C toolchain and linker to cross-compile every
binary for `x86_64-unknown-linux-musl`, staging them under
`dist/<variant>/<bin>`, and hands them to the `docker/build-push-action`
matrix in `.github/workflows/release.yml`. Using zig avoids installing
`musl-tools` on the runner and handles C dependencies (aws-lc-sys, etc.)
that ship in the transitive graph.

## Plaid server requires API credentials

The `plaid-server` binary requires Plaid API credentials (`client_id` and
`secret`) to operate. Pass them via a custom config file mounted into the
container (see [Custom configuration](#custom-configuration)). Without
valid credentials, the server will start but API calls will fail.
