# RFC-0007: Remove the RocksDB Store Backend

- **Status**: Implemented
- **Created**: 2026-04-24

## Problem Statement

The workspace has historically shipped three `KvStore` backends: `inmemory`,
`rocksdb`, and `sql` (PostgreSQL). The `rocksdb` backend was originally added
to give single-node deployments durable storage without a database dependency.
Over time it has become the weakest link in the build and deployment story:

- **Build cost**: `rocksdb-sys` requires `libclang` at build time for bindgen
  and produces the largest C dependency graph in the workspace (tens of
  thousands of lines of C++ / headers). Every CI runner had to install
  `libclang-dev` before a single cargo command; cold builds paid for the
  rocksdb compile path regardless of which binary was being built.
- **Cross-compilation friction**: the rocksdb feature matrix forced us to
  juggle `bindgen-runtime` vs `bindgen-static` default features across every
  downstream crate (`bdp-kv-store-rocksdb`, `bdp-mock`) and the Dockerfile
  contained a `sed` rewrite to swap them at image build time. Attempts to
  cross-compile (MUSL, zigbuild) tripped over the static libclang story.
- **Operational drift**: the `sql` backend (RFC-0004 addendum; shipped with
  `bdp-kv-store-sql`) is the recommended production backend. Every recent
  deployment uses Postgres. The `rocksdb` branch of the match arm is no
  longer exercised by ops runbooks, integration tests, or production
  dashboards — it exists but is untested in practice.
- **Feature surface vs. users**: a single-node persistent store that only
  one process can open does not match the deployment topology for any
  current consumer. Everyone either wants ephemeral `inmemory` (tests,
  dev) or durable `sql` (staging, prod).

The cost of keeping rocksdb outweighs its benefit.

## Decision

Remove the RocksDB backend entirely from the workspace.

### Deletions

1. Delete the `store/bdp-kv-store-rocksdb` crate.
2. Drop the workspace member + workspace-dependency entries in the root
   `Cargo.toml`.
3. Drop `bdp-kv-store-rocksdb.workspace = true` from `bdp-plaid`,
   `bdp-yapily`, and `bdp-mock`.
4. Delete the `bindgen-runtime` / `bindgen-static` passthrough features on
   `bdp-mock` (only reason they existed was rocksdb's C dependency).
5. Remove the `StoreConfig::RocksDb { path }` enum variant from all three
   `implementations/*/src/config.rs` files and the matching dispatch arm
   in `bin/<server>.rs`.
6. Remove `libclang-dev` installation steps from CI (`.github/actions/
   build-binaries/action.yml`, `.github/workflows/pr.yml`,
   `.github/workflows/release.yml`).
7. Simplify the `Dockerfile`: drop the Alpine `seed` stage and the
   `/data` chown seeding (no longer needed now that no backend writes
   to `/data`).

### Configuration migration

The embedded `docker/docker.conf` and every `config.example.conf` now
only advertise `inmemory` and `sql` backends. Previous rocksdb stanzas
are replaced with sql stanzas pointing at the `postgresql://bdp:bdp@
postgres:5432/bdp` connection string the docker-compose stack already
provides.

Operators with running deployments that used rocksdb must:

1. Stand up a Postgres instance (e.g. the one bundled in
   `docker-compose.yml`).
2. Rewrite the relevant `store` stanza from:
   ```hocon
   store { type = "rocksdb", path = "/data/store" }
   ```
   to:
   ```hocon
   store {
       type = "sql"
       connection_string = "postgresql://<user>:<pass>@<host>:5432/<db>"
   }
   ```
3. Accept that existing rocksdb data will not be migrated automatically.
   Consents, snapshots, and commitment state recorded in rocksdb are lost
   on cutover. The affected data is regenerated in the normal course of
   operation: consents are re-authorized, snapshots rebuild on the next
   sync, commitment state re-accrues per cursor. There is no one-shot
   migration tool and none is planned; the population of rocksdb-backed
   deployments is zero in practice.

### Non-goals

- We do not replace rocksdb with a different embedded KV store
  (sled/redb/fjall). The `KvStore` trait remains, but only two
  implementations ship: `inmemory` and `sql`. A third implementation
  can be added later if a concrete use case emerges — the trait
  abstraction is deliberately preserved.
- We do not change the `KvStore` trait shape. Nothing about the trait
  is rocksdb-specific.
- We do not rewrite historical RFCs (0002, 0003, 0004) that reference
  rocksdb. They remain accurate records of decisions made when rocksdb
  was a shipped backend.

## Consequences

**Build & CI**
- CI no longer installs `libclang-dev`. Cold builds on fresh runners
  save the apt install + the rocksdb C compile time on every job.
- The bindgen feature swap (`sed 's/bindgen-runtime/bindgen-static/'`)
  is gone. Dockerfile is smaller and easier to read.
- Cross-compilation becomes tractable without bindgen's libclang.

**Runtime**
- `inmemory` and `sql` are the only backends. Tests that used to
  exercise the rocksdb path must use one of the two remaining
  backends — in practice they already do (most tests use `inmemory`
  via `bdp-kv-store-inmemory`; `test-integration` tests use
  testcontainers Postgres).
- Default store for every binary is still `inmemory` (no persistence).
  The embedded `docker/docker.conf` opts every server into `sql`
  against the docker-compose Postgres.

**Docs**
- `README.md` and `docs/docker-build.md` operationally describe the
  two-backend world.
- This RFC is the authoritative record of the removal.
