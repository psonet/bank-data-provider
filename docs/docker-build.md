# Docker Build Guide

This guide covers building and running BDP server binaries as Docker images.
The build produces fully statically linked MUSL binaries packaged in `FROM scratch`
images with no runtime OS dependencies beyond CA certificates.

## Prerequisites

- Docker 24+ with BuildKit enabled (default since Docker 23)
- Docker Compose v2 (`docker compose`, not `docker-compose`)

## Quick Start

Build a single image directly with `docker build`:

```sh
# fake-server (synthetic data provider)
docker build \
  --build-arg BIN_NAME=fake-server \
  --build-arg BIN_CRATE=bdp-fake \
  -t bdp-fake-server \
  .

# yapily-server (Yapily bank aggregator)
docker build \
  --build-arg BIN_NAME=yapily-server \
  --build-arg BIN_CRATE=bdp-yapily \
  -t bdp-yapily-server \
  .

# plaid-server (WIP -- panics at startup, see note below)
docker build \
  --build-arg BIN_NAME=plaid-server \
  --build-arg BIN_CRATE=bdp-plaid \
  -t bdp-plaid-server \
  .
```

Run a built image:

```sh
docker run --rm -p 8080:8080 bdp-fake-server
```

## Docker Compose

`docker-compose.yml` defines all three services with their port mappings.

```sh
# Build all images
docker compose build

# Build a single image
docker compose build fake-server

# Start a service (builds first if not already built)
docker compose up fake-server

# Start in detached mode
docker compose up -d fake-server
```

Port assignments:

| Service | gRPC (host) | HTTP callback (host) | Container port |
|---|---|---|---|
| fake-server | 8080 | 8081 | 8080 / 8081 |
| yapily-server | 8082 | 8083 | 8080 / 8081 |
| plaid-server | 8084 | -- | 8080 |

## Build Arguments

The Dockerfile is parameterized with two required build arguments:

| Argument | Purpose | Values |
|---|---|---|
| `BIN_NAME` | Cargo binary target name | `fake-server`, `yapily-server`, `plaid-server` |
| `BIN_CRATE` | Workspace crate containing the binary | `bdp-fake`, `bdp-yapily`, `bdp-plaid` |

Both arguments must be provided together. `BIN_CRATE` is passed to
`cargo build --package` to explicitly select the workspace crate. `BIN_NAME`
selects the binary within that crate via `cargo build --bin`.

## Configuration

The embedded HOCON defaults bind all servers to `[::1]` (IPv6 loopback). This
prevents any external connections, including connections from the host into the
container. To expose a server, provide a config override that binds to `[::]`
or `0.0.0.0`.

Create a minimal override file on the host, for example `/path/to/override.conf`:

```hocon
server.host = "[::]"
```

Mount it into the container and pass it with the `-c` flag:

```sh
docker run --rm \
  -p 8080:8080 \
  -v /path/to/override.conf:/config/override.conf:ro \
  bdp-fake-server \
  -c /config/override.conf
```

When using Docker Compose, add a `volumes` and `command` entry to the service:

```yaml
services:
  fake-server:
    image: bdp-fake-server:latest
    ports:
      - "8080:8080"
    volumes:
      - /path/to/override.conf:/config/override.conf:ro
    command: ["-c", "/config/override.conf"]
```

## RocksDB Persistence

When `store.type = "rocksdb"` is set in the config, the server writes its
RocksDB database to a path on the container filesystem. Without a volume mount
that data is lost when the container stops.

Mount a host directory or a named volume at the configured data path:

```sh
docker run --rm \
  -p 8080:8080 \
  -v bdp-fake-data:/data \
  -v /path/to/override.conf:/config/override.conf:ro \
  bdp-fake-server \
  -c /config/override.conf
```

With a named volume in Docker Compose:

```yaml
services:
  fake-server:
    image: bdp-fake-server:latest
    volumes:
      - bdp-fake-data:/data
      - /path/to/override.conf:/config/override.conf:ro
    command: ["-c", "/config/override.conf"]

volumes:
  bdp-fake-data:
```

Set `store.path` in your override config to match the mount point (e.g. `/data`).

## Image Details

| Property | Value |
|---|---|
| Builder base | `rust:1.83-alpine3.21` |
| Runtime base | `FROM scratch` (empty filesystem) |
| Libc | MUSL (statically linked) |
| Binary | Stripped release build, `x86_64-unknown-linux-musl` |
| CA certificates | `/etc/ssl/certs/ca-certificates.crt` (copied from builder) |
| Process user | UID 65534 (`nobody`) |
| Entrypoint | `/usr/local/bin/server` |

The images contain only the server binary and CA certificates. There is no
shell, package manager, or OS userland.

## Build Architecture

The Dockerfile uses four stages with `cargo-chef` for dependency layer caching:

```mermaid
graph TD
    A[Stage 1: chef - Install cargo-chef and Alpine build tools]
    B[Stage 2: planner - COPY source, generate recipe.json]
    C[Stage 3: builder - Cook dependencies, then build binary]
    D[Stage 4: runtime - FROM scratch, copy binary and CA certs]

    A --> B
    B --> C
    C --> D
```

**Stage 1 (chef):** Installs Alpine build dependencies (clang 19, LLVM 19,
cmake, musl-dev) and `cargo-chef` into the base Rust image. This layer is
shared between the planner and builder stages.

**Stage 2 (planner):** Copies the entire source tree and runs
`cargo chef prepare` to produce `recipe.json`, a dependency skeleton that
captures all transitive dependency metadata without the application source.

**Stage 3 (builder):** Runs `cargo chef cook` with `recipe.json` to compile
all dependencies for `x86_64-unknown-linux-musl`. This layer is cached by
Docker and only invalidated when `Cargo.toml` or `Cargo.lock` changes, not
when application source changes. Then copies source and runs
`cargo build --release --package $BIN_CRATE --bin $BIN_NAME`, followed by
`strip` to reduce binary size.

**Stage 4 (runtime):** Copies only the stripped binary and CA certificate bundle
from the builder into an empty `FROM scratch` image.

## MUSL Considerations

RocksDB uses `bindgen` to generate Rust bindings for its C++ API. Under MUSL
(Alpine / static linking), `bindgen` must link `libclang` statically rather than
loading it at runtime via `dlopen`. Two feature flags control this behavior in
`bdp-kv-store-rocksdb` and `bdp-fake`:

| Feature | Behavior | Use when |
|---|---|---|
| `bindgen-runtime` (default) | Loads `libclang` dynamically at build time | macOS, glibc Linux (local dev) |
| `bindgen-static` | Links `libclang` statically at build time | MUSL targets (Docker Alpine) |

The two features are mutually exclusive. The Dockerfile builds with the
default features, which activates `bindgen-runtime`. Under Alpine the builder
stage sets `LIBCLANG_PATH=/usr/lib/llvm19/lib` so that the runtime dynamic
load resolves correctly during the build step itself. The resulting binary is
still fully statically linked at the libc level.

To switch to `bindgen-static` explicitly (e.g. for cross-compilation from a
glibc host targeting MUSL):

```sh
cargo build \
  --release \
  --target x86_64-unknown-linux-musl \
  --bin fake-server \
  --no-default-features \
  --features bindgen-static
```

## Note: plaid-server Is a WIP Stub

The `plaid-server` binary builds successfully but panics immediately at
startup. All integration methods are implemented with `todo!()`. Do not use
`plaid-server` in any environment where it is expected to serve traffic.
