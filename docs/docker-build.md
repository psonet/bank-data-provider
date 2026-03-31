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
# mock-server (synthetic data provider)
docker build \
  --build-arg BIN_NAME=mock-server \
  --build-arg BIN_CRATE=bdp-mock \
  -t bdp-mock-server \
  .

# yapily-server (Yapily bank aggregator)
docker build \
  --build-arg BIN_NAME=yapily-server \
  --build-arg BIN_CRATE=bdp-yapily \
  -t bdp-yapily-server \
  .

# plaid-server (Plaid bank aggregator)
docker build \
  --build-arg BIN_NAME=plaid-server \
  --build-arg BIN_CRATE=bdp-plaid \
  -t bdp-plaid-server \
  .
```

Run a built image:

```sh
docker run --rm -p 8080:8080 -p 8081:8081 bdp-mock-server
```

## Docker Compose

`docker-compose.yml` defines all three services with their port mappings.

```sh
# Build all images
docker compose build

# Build a single image
docker compose build mock-server

# Start a service (builds first if not already built)
docker compose up mock-server

# Start in detached mode
docker compose up -d mock-server
```

Port assignments:

| Service | gRPC (host) | HTTP callback (host) | Container port |
|---|---|---|---|
| mock-server | 8080 | 8081 | 8080 / 8081 |
| yapily-server | 8082 | 8083 | 8080 / 8081 |
| plaid-server | 8084 | 8085 | 8080 / 8081 |

## Build Arguments

The Dockerfile is parameterized with two required build arguments:

| Argument | Purpose | Values |
|---|---|---|
| `BIN_NAME` | Cargo binary target name | `mock-server`, `yapily-server`, `plaid-server` |
| `BIN_CRATE` | Workspace crate containing the binary | `bdp-mock`, `bdp-yapily`, `bdp-plaid` |

Both arguments must be provided together. `BIN_CRATE` is passed to
`cargo build --package` to explicitly select the workspace crate. `BIN_NAME`
selects the binary within that crate via `cargo build --bin`.

## Runtime Defaults

Each image ships with a built-in Docker config at `/etc/server/docker.conf`
(source: `docker/docker.conf`). The ENTRYPOINT loads it automatically:

```
ENTRYPOINT ["/usr/local/bin/server", "-vv", "-c", "/etc/server/docker.conf"]
```

This overlay changes three things from the embedded developer defaults:

| Setting | Embedded default | Docker override |
|---|---|---|
| gRPC / HTTP listen address | `[::1]` (loopback) | `[::]` (all interfaces) |
| Log level | error | info (`-vv`) |
| Store type & data paths | in-memory | RocksDB under `/data` (`/data/store`, `/data/bank-data`) |

No manual config file is needed to start a container — `docker run` works
out of the box.

## Custom Configuration

To override the Docker defaults, mount your own HOCON file and pass it as
the argument (replaces the default ENTRYPOINT args):

```sh
docker run --rm \
  -p 8080:8080 -p 8081:8081 \
  -v ./my-override.conf:/config/override.conf:ro \
  bdp-mock-server \
  -vv -c /config/override.conf
```

## RocksDB Persistence

The Docker config writes RocksDB data under `/data`. Without a volume mount
this data is lost when the container stops.

For persistent storage, mount a named volume at `/data`:

```sh
docker run --rm \
  -p 8080:8080 -p 8081:8081 \
  -v bdp-mock-data:/data \
  bdp-mock-server
```

Docker Compose already includes named volumes per service (`mock-server-data`,
`yapily-server-data`, `plaid-server-data`). Data survives `docker compose down`
and is only removed with `docker compose down -v`.

## Image Details

| Property | Value |
|---|---|
| Builder base | `rust:1.93-alpine3.21` |
| Runtime base | `FROM scratch` (empty filesystem) |
| Libc | MUSL (statically linked) |
| Binary | Stripped release build (native Alpine MUSL) |
| CA certificates | `/etc/ssl/certs/ca-certificates.crt` (copied from builder) |
| Docker config | `/etc/server/docker.conf` (baked in from `docker/docker.conf`) |
| Data directory | `/data` (owned by UID 65534, writable) |
| Process user | UID 65534 (`nobody`) |
| Entrypoint | `/usr/local/bin/server -vv -c /etc/server/docker.conf` |

The images contain only the server binary, CA certificates, the Docker config
overlay, and an empty `/data` directory. There is no shell, package manager,
or OS userland.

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
all dependencies. This layer is cached by Docker and only invalidated when
`Cargo.toml` or `Cargo.lock` changes, not when application source changes.
Then copies source, re-applies the `bindgen-static` feature switch, and runs
`cargo build --release --package $BIN_CRATE --bin $BIN_NAME`, followed by
`strip` to reduce binary size.

**Stage 4 (runtime):** Copies only the stripped binary and CA certificate bundle
from the builder into an empty `FROM scratch` image.

## MUSL Considerations

RocksDB uses `bindgen` to generate Rust bindings for its C++ API. Under MUSL
(Alpine / static linking), `bindgen` must link `libclang` statically rather than
loading it at runtime via `dlopen`. Two feature flags control this behavior in
`bdp-kv-store-rocksdb` and `bdp-mock`:

| Feature | Behavior | Use when |
|---|---|---|
| `bindgen-runtime` (default) | Loads `libclang` dynamically at build time | macOS, glibc Linux (local dev) |
| `bindgen-static` | Links `libclang` statically at build time | MUSL targets (Docker Alpine) |

The two features are mutually exclusive. The Dockerfile switches from
`bindgen-runtime` to `bindgen-static` via `sed` in both the planner and
builder stages (the planner switch ensures `cargo-chef` captures the correct
feature set; the builder switch is re-applied because `COPY .` overwrites it).

Static linking of `libclang` pulls in the full LLVM library, which introduces
several Alpine-specific challenges that the Dockerfile addresses:

1. **Merged LLVM archive.** Alpine's LLVM packages provide individual component
   `.a` files but no monolithic `libLLVM-19.a`. The `clang-sys` crate expects
   the monolithic name, so the Dockerfile merges all component archives into
   `libLLVM-19.a` using `ar -M`.

2. **llvm-config wrapper.** Alpine's `llvm-config --shared-mode` returns
   `"shared"` (it was built with shared libs). This causes `clang-sys` to emit
   wrong linker flags. A wrapper script intercepts `--shared-mode` and returns
   `"static"` instead.

3. **ZSTD linkage.** LLVM's static archives reference `zstd` symbols, but
   `clang-sys` does not emit `cargo:rustc-link-lib=zstd`. The Dockerfile sets
   `RUSTFLAGS="-C link-arg=-Wl,-Bstatic,-lzstd,-Bdynamic"` to inject a
   statically-resolved `-lzstd` into all link commands. The `-Bstatic`/
   `-Bdynamic` wrapper is required because a bare `-lzstd` resolves to the
   shared library, producing a dynamically linked build-script binary that
   cannot execute under MUSL's static linking model.

## Note: Plaid Server Requires API Credentials

The `plaid-server` binary requires Plaid API credentials (`client_id` and
`secret`) to operate. Pass them via a custom config file mounted into the
container (see [Custom Configuration](#custom-configuration)). Without
valid credentials, the server will start but API calls will fail.
