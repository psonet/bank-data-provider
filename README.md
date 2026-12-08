# Bank Data Provider

Core service for accessible bank data in the PSO Network. Provides a
unified gRPC API for consent management, account listing, and transaction
synchronization across multiple bank aggregators, enabling PSO Network
participants to securely access financial data with cryptographic
integrity guarantees.

## Key Capabilities

- **Multi-provider abstraction** -- uniform interface over Yapily, Plaid,
  and other bank aggregators via pluggable integration traits
- **Cursor-based delta sync** -- efficient incremental synchronization
  that streams only Added/Modified/Removed changes between syncs,
  computed via SHA-256 content-hash snapshots without persisting any
  financial data at rest (RFC-0002)
- **Verifiable integrity** -- Verkle tree commitment of transaction
  sets using KZG polynomial commitments over BLS12-381. Each streamed
  change includes pre/post-mutation proofs, and each sync session ends
  with a `SyncCommitment` containing the tree root, enabling third-party
  verification (RFC-0003)
- **Raw transaction read** -- a date-range read of one account beside the
  sync: every transaction of the range with its direction, unfiltered and
  unconverted. It has no side effects and nothing in it is signed, so it
  is for display only (RFC-0021)
- **Trusted execution** -- TEE attestation via RA-TLS proves code
  integrity and data provenance, closing the trust chain from bank API
  to verifier (RFC-0004)
- **Privacy by design** -- only non-reversible SHA-256 hashes are
  persisted; full transaction and account data is processed in-flight
  and never written to disk

## Architecture

```mermaid
graph TD
    CLIENT["Client"]

    subgraph GRPC["gRPC Transport"]
        CONSENT_SVC["ConsentService"]
        ACCOUNT_SVC["AccountService"]
        TX_SVC["TransactionService"]
    end

    subgraph ORCHESTRATION["Orchestration Layer"]
        CONSENT_ORCH["ConsentServiceOrchestrator"]
        ACCOUNT_ORCH["AccountServiceOrchestrator"]
        TX_ORCH["TransactionSyncOrchestrator"]
        RAW_ORCH["RawTransactionOrchestrator"]
    end

    subgraph SYNC_PIPELINE["Sync Pipeline"]
        PROVER["TransactionSyncProver"]
        EXCHANGE["TransactionSyncExchangeRate"]
        FINGERPRINT["TransactionSyncFingerprinter"]
        COMMIT["TransactionSyncCommitment"]
        ADAPTER["TransactionSyncAdapter"]
    end

    VERKLE["Verkle Tree — KZG over BLS12-381"]
    FS["Fingerprint Service — cross-provider deduplication"]
    XR["Exchange-Rate Service — settlement currency"]

    TX_INT["TransactionIntegration"]
    TX_SYNC_INT["TransactionSyncIntegration"]
    RAW_INT["RawTransactionIntegration"]
    PROVIDER["Provider Integration"]
    BANK["Bank Aggregator API"]

    CONSENT_KV["ConsentStoreKv"]
    SNAPSHOT_KV["SnapshotStoreKv"]
    COMMITMENT_KV["CommitmentStoreKv"]

    KV["KvStore trait"]
    INMEM["InMemoryBackend"]
    SQL["SqlKvStore"]

    CLIENT --> TX_SVC
    CLIENT --> CONSENT_SVC
    CLIENT --> ACCOUNT_SVC

    CONSENT_SVC --> CONSENT_ORCH
    ACCOUNT_SVC --> ACCOUNT_ORCH
    TX_SVC -->|"ListTransactions"| TX_ORCH
    TX_SVC -->|"ListRawTransactions"| RAW_ORCH

    CONSENT_ORCH --> CONSENT_KV
    CONSENT_ORCH -->|"ConsentIntegration"| PROVIDER
    ACCOUNT_ORCH -->|"AccountIntegration"| PROVIDER

    TX_ORCH --> PROVER
    PROVER --> EXCHANGE
    EXCHANGE --> FINGERPRINT
    EXCHANGE --> XR
    FINGERPRINT --> COMMIT
    FINGERPRINT --> FS

    COMMIT --> VERKLE
    COMMIT --> COMMITMENT_KV
    COMMIT --> HEAD_KV

    COMMIT --> ADAPTER
    COMMIT -.->|"native sync providers"| TX_SYNC_INT

    ADAPTER --> SNAPSHOT_KV
    ADAPTER --> TX_INT

    RAW_ORCH -->|"beside the sync pipeline, no stored state"| RAW_INT

    TX_INT --> PROVIDER
    TX_SYNC_INT --> PROVIDER
    RAW_INT --> PROVIDER

    PROVIDER --> BANK

    CONSENT_KV --> KV
    SNAPSHOT_KV --> KV
    COMMITMENT_KV --> KV
    KV --> INMEM
    KV --> SQL
```

### Sync Pipeline

Transaction sync is a **composable pipeline** of layered stages. Each
stage implements `TransactionSyncIntegration` and wraps the next one,
adding its concern without coupling to the layers above or below.

```mermaid
graph TD
    SVC["TransactionService<br/>gRPC server-side streaming"]
    ORCH["TransactionSyncOrchestrator<br/>consent resolution, pagination,<br/>bounded channel with backpressure"]
    PROVER["TransactionSyncProver<br/>per-change Ed25519 signatures,<br/>TEE attestation report"]
    EXCHANGE["TransactionSyncExchangeRate<br/>settlement amount + rate<br/>per consumption record"]
    FINGERPRINT["TransactionSyncFingerprinter<br/>deduplication fingerprint<br/>per claimed record"]
    COMMIT["TransactionSyncCommitment<br/>per-account lease, proofs against<br/>the sync's two roots, sequence"]
    ADAPTER["TransactionSyncAdapter<br/>snapshot diff,<br/>Added/Modified/Removed"]
    TX_INT["TransactionIntegration<br/>raw transaction batches<br/>by date range"]
    TX_SYNC["TransactionSyncIntegration<br/>pre-computed change batches"]
    PROVIDER["Provider Integration"]
    BANK["Bank Aggregator API"]

    COMMITMENT_KV["CommitmentStoreKv"]
    HEAD_KV["SyncHeadStoreKv<br/>lease + sequence (CAS)"]
    SNAPSHOT_KV["SnapshotStoreKv"]
    VERKLE["Verkle Tree<br/>KZG over BLS12-381"]
    FS["Fingerprint Service<br/>threshold OPRF,<br/>first-claim deduplication"]
    XR["Exchange-Rate Service<br/>one rate per pair<br/>per instant"]

    SVC --> ORCH
    ORCH --> PROVER
    PROVER --> EXCHANGE
    EXCHANGE -->|"one call per foreign-currency record"| XR
    EXCHANGE --> FINGERPRINT

    FINGERPRINT -->|"per key epoch of a page:<br/>blinded points, then fingerprints"| FS
    FINGERPRINT --> COMMIT

    COMMIT --> VERKLE
    COMMIT --> COMMITMENT_KV

    COMMIT --> ADAPTER
    COMMIT -.->|"native sync providers"| TX_SYNC

    ADAPTER --> TX_INT
    ADAPTER --> SNAPSHOT_KV

    TX_INT --> PROVIDER
    TX_SYNC --> PROVIDER
    PROVIDER --> BANK
```

### Integration Traits

Each provider crate implements the integration traits from
`bdp-integration`. There are two strategies for transaction sync:

| Strategy | Trait | How It Works |
|----------|-------|--------------|
| **Date-range** | `TransactionIntegration` | Provider returns raw transactions by date range. `TransactionSyncAdapter` wraps this and computes Added/Modified/Removed via content-hash snapshot diff. |
| **Native sync** | `TransactionSyncIntegration` | Provider returns pre-categorized changes directly. No adapter or snapshot needed -- changes feed directly into the commitment layer. |

Both strategies converge at the same `TransactionSyncIntegration` trait
boundary and feed through the same commitment and orchestration layers.

Beside either strategy, every provider implements
`RawTransactionIntegration`: a date-range read with the direction of each
transaction, served by `ListRawTransactions` (RFC-0021). It is not a stage
of the sync pipeline and shares no state with it.

### Persistence

Each domain store is a separate generic adapter over the `KvStore`
trait. No domain crate depends on a concrete storage backend.

| Store | Persists | Key | Namespace |
|-------|----------|-----|-----------|
| `ConsentStoreKv` | Consent records + credentials, **sealed** under an enclave-derived key (RFC-0010) | `{consent_id}` | `consent_records` |
| `ConsentStoreKv` | Pending-consent index for deduplication (sealed) | `{installation_id}:{institution_id}` | `pending_index` |
| `ConsentStoreKv` | Provider reference → consent (sealed) | `{provider_ref}` | `provider_ref_index` |
| `SnapshotStoreKv` | `tx_id → content_hash` maps | `{consent}:{account}:{cursor}` | `snapshots` |
| `CommitmentStoreKv` | Serialized Verkle tree state | `{consent}:{account}:{cursor}` | `sync_state` |
| `SyncHeadStoreKv` | Per-account sync head: commitment sequence, last cursor and root, lease (RFC-0012) | `{consent}:{account}` | `sync_heads` |
| `PlaidSyncStoreKv` (`bdp-plaid`) | Per-account Plaid stream cursor and the changes not yet delivered, epoch-sealed (RFC-0020) | `{consent}:{account}:{cursor}` | `plaid_sync` |
| `Heartbeat` | One record per running instance, rewritten with compare-and-swap; a clone or a rolled-back store quarantines the instance (RFC-0012) | `instance:{id}` | `instances` |
| `KvEpochLedger` | The store envelope's epoch ledger: current and retired key epochs, re-wrap progress, the key id of every epoch ever open (RFC-0014) | `envelope` | `store_meta` |

Every record is versioned and the `KvStore` trait offers
`put_if_version` (RFC-0012), which the sync head, the heartbeat and the
epoch ledger use to serialize writers across instances. Deleting a consent
erases its snapshots, tree states and sync head (`KvConsentEraser`), and a
retention janitor, off by default (`consent.retention.enabled`), deletes
consents that can no longer produce data (RFC-0014). Backends are swappable at startup:
`InMemoryBackend` for development and tests, `SqlKvStore`
(Postgres-backed, with per-namespace TTL) for production.

## Client Integration

The service exposes three gRPC services. A client interacts with them
in a sequential lifecycle: consent → accounts → transaction sync. The raw
transaction read (section 4) is an optional call beside the sync: it needs
an active consent and an account, and can run at any time.

### 1. Consent Lifecycle

```protobuf
service ConsentService {
  rpc InitializeConsent(InitializeConsentRequest) returns (InitializeConsentResponse);
  rpc GetConsent(GetConsentRequest)               returns (GetConsentResponse);
  rpc RevokeConsent(RevokeConsentRequest)          returns (RevokeConsentResponse);
  rpc RecoverConsent(RecoverConsentRequest)        returns (RecoverConsentResponse);
  rpc ExtendConsent(ExtendConsentRequest)          returns (ExtendConsentResponse);
}
```

```
InitializeConsent(institution_id, country_code, installation_id, redirect_url)
  → { consent_id, authorization_url }

User opens authorization_url in browser, grants access at the bank.

GetConsent(consent_id)
  → { consent: { status: ACTIVE, features: [EXTENSION], ... } }

ExtendConsent(consent_id, user_confirmed_at)
  → { consent_id, reconfirm_by }
```

`GetConsent` returns a `features` list indicating which optional
operations the consent supports. Clients must check for
`CONSENT_FEATURE_EXTENSION` before calling `ExtendConsent`. Providers
that do not support extension (Mock, Plaid) omit the feature flag; only
Yapily UK OBIE consents include it.

### 2. Account Discovery

```protobuf
service AccountService {
  rpc ListAccounts(ListAccountsRequest) returns (ListAccountsResponse);
}
```

```
ListAccounts(consent_id)
  → { accounts: [{ id, name, mask, urn }, ...] }
```

### 3. Transaction Sync (Server-Side Streaming)

```protobuf
service TransactionService {
  rpc ListTransactions(ListTransactionsRequest)
      returns (stream ListTransactionsResponseItem);
}
```

The client sends a single request and receives a stream of
`TransactionChange` messages followed by a final `SyncCommitment`:

```
ListTransactions(consent_id, account_id, start_timestamp, end_timestamp,
                 settlement_currency, worldwide_day)
  → stream:
      TransactionChange { change_type: ADDED,    transaction: {...}, prev_proof, curr_proof, signature }
      TransactionChange { change_type: ADDED,    transaction: {...}, prev_proof, curr_proof, signature }
      TransactionChange { change_type: MODIFIED, transaction: {...}, prev_proof, curr_proof, signature }
      ...
      SyncCommitment { next_cursor, commitment_root, prev_commitment_root,
                        transaction_count, attestation, enclave_public_key, sync_timestamp,
                        commitment_signature, runtime_manifest, deployment_registration }
```

Every request names the worldwide day it settles under (`worldwide_day`,
`YYYYMMDD`, RFC-0019): `end_timestamp` must end local day D in some UTC
offset, a first sync's window is that one day, and the settlement the
stream ends with signs D.

For subsequent syncs, the client passes `next_cursor` instead of
`start_timestamp`, and a later day than the one the cursor was issued for.
The server detects only changes since the previous
cursor — new transactions appear as `ADDED`, changed ones as
`MODIFIED`, and disappeared ones as `REMOVED`.

```
ListTransactions(consent_id, account_id, cursor: "abc123", end_timestamp, worldwide_day)
  → stream:
      TransactionChange { change_type: ADDED,   ..., signature }
      TransactionChange { change_type: REMOVED, ..., signature }
      SyncCommitment { next_cursor: "def456", commitment_root, prev_commitment_root,
                        attestation, enclave_public_key, sync_timestamp, ... }
```

### 4. Raw Transaction Read (RFC-0021)

```protobuf
service TransactionService {
  rpc ListRawTransactions(ListRawTransactionsRequest)
      returns (stream RawTransaction);
}
```

A date-range read beside the sync, for a consumer that shows a user their
account history. It returns every transaction of the range as the provider
reports it now, with the direction of each:

```
ListRawTransactions(consent_id, account_id, start_timestamp, end_timestamp)
  → stream:
      RawTransaction { transaction: {...}, direction: OUTFLOW }
      RawTransaction { transaction: {...}, direction: INFLOW }
      ...
```

- The range is `[start_timestamp, end_timestamp)` on a transaction's
  settlement time, or on its initialization time when it has not settled.
  Its length is not limited; a provider returns the history it holds.
- Nothing is filtered: pending, posted and cancelled transactions are
  returned, consumption or not.
- The read has no side effects. It issues no cursor, reads and writes no
  sync state, converts no amount and claims no record, so it can run at any
  time without disturbing `ListTransactions`.
- **Nothing in the response is signed**, proved or attested. Raw records are
  for display; anything that settles must come from `ListTransactions`.
- A stream that ends without an error is complete. One that ends with an
  error is void: discard what arrived and call again.

### Client Verification

Verification applies to `ListTransactions` only. A `RawTransaction` from
`ListRawTransactions` carries no signature, proof or attestation, and no
`SyncCommitment` ends its stream, so there is nothing to verify on it.

Each `TransactionChange` is independently verifiable. The client can:

1. **Verify Ed25519 signatures** -- each change carries an Ed25519
   signature from the enclave, bound to the consent and account it was
   served for. Verify it against the `enclave_public_key` from the
   `SyncCommitment` to confirm the change was produced by the attested
   enclave for this session. The `SyncCommitment` itself carries a
   `commitment_signature` over the roots, cursor, count and timestamp.
2. **Verify TEE attestation** -- the `SyncCommitment` includes the
   enclave's boot attestation report, which binds `enclave_public_key`
   and the digest of `runtime_manifest` to the enclave's measurement
   (binary hash), both read from the verified report itself. The signature chain links back to the
   hardware vendor's CA (RFC-0008). The `runtime_manifest` discloses the
   data source (provider, build profile, upstream host, environment,
   credential identity); recompute its digest and apply a source policy
   to tell production from sandbox or mock.
3. **Verify each change against the commitment roots** -- load the KZG
   SRS the prover disclosed (`runtime_manifest.srs_digest`, RFC-0010;
   the CLI takes `--srs <file|url> --srs-sha256 <pin>`), then check every
   `curr_proof` against `commitment_root` and every `prev_proof` against
   `prev_commitment_root`: as an absence proof for an `ADDED` change
   (RFC-0011), as a membership proof of the disclosed `prev_value` for a
   `MODIFIED` or `REMOVED` one. A prover on the development SRS is
   rejected by the production source policy.
4. **Verify continuity** -- the `SyncCommitment` carries a signed
   per-account `sequence` (RFC-0012). Keep the last `(sequence,
   commitment_root)` you accepted and require the next stream to carry
   `sequence + 1` with that root as its `prev_commitment_root` (the CLI's
   `--after <seq>:<root>`). Anything else is a fork or a rollback, now
   visible rather than silent.
6. **Carry the policy as a document** -- accepted measurements, TCB
   floors, SRS digests, accepted upstream CAs, release
   signers, AMD CRLs and revoked chip ids live in a verifier registry
   file (RFC-0013, RFC-0016; `--registry`, `VerifierRegistry::load`).
   Each release publishes its measurements as a fragment of that format,
   signed by the release signing key; a verifier lists the key in its own
   policy and passes the fragment with `--release-fragment`, which
   contributes measurements and binaries only, and only when signed.
   Every release's fragment is mirrored to the public release registry
   at <https://psonet.github.io/bank-data-provider/>, indexed by
   `releases.json`.
7. **Know what the manifest says about the source** -- the runtime
   manifest discloses the deployment's jurisdiction and the digests of
   the CA bundle its upstream client trusts exclusively (RFC-0016); the
   production policy requires the bank-identifier scheme to fit the
   jurisdiction and the upstream to be pinned to a CA the verifier lists.
   Since schema 7 it also discloses the exchange-rate service and its CA
   pins, and the central-bank reference policy — enabled sources with
   their hosts, tolerance, mode (RFC-0018). Since schema 8 it discloses
   the fingerprint service's epoch calendar, which a policy can pin
   (RFC-0020).
8. **Recompute the reference rates** -- a converted change names the
   central-bank rows its rate was checked against (`reference_route`,
   indices into the commitment's `reference_evidence`), whose canonical
   digest is under the commitment signature. Resolve each bank's leaf
   hash to the chain it presented (`GET /tee/reference-certs/{hex}` on
   the provider's management surface, or a CT log), validate it at the
   observation time against your roots, rebuild every route and compare
   the deviation with the disclosed tolerance (the CLI's
   `--settlement-currency`, `--reference-certs-url`, `--reference-cert`).
5. **Replay and audit** -- recompute the tree by replaying all changes
   and confirm the final root matches `commitment_root`.

A standalone verification library (`bdp-sync-validator`) is provided
for client-side verification of commitment proofs (under the disclosed
SRS), Ed25519 change and commitment signatures, runtime manifests and
source policy, TEE attestation reports and deployment registrations,
with both Rust and C FFI interfaces. The [TEE Operations
Guide](docs/tee-operations.md) walks through the checks in order.

### Generated Clients and Their Dependencies

The API is delivered the way the other PSO contracts are: as a module on the
Buf Schema Registry,
[`buf.build/psonet/pso-bank-data-provider`](https://buf.build/psonet/pso-bank-data-provider),
from which the BSR generates the client SDKs. No client code is built or
committed in this repository. Every push to `main` publishes the module under
the `main` label; every release tag publishes it under that tag, so a consumer
pins a version the same way it pins a crate or a Maven artifact.

The module imports `net.pso.common.v1` — `Currency`, `Money`, `OperationError`
and the `server_error` / `method_errors` options — from the shared module
[`buf.build/psonet/pso-protobuf-common`](https://buf.build/psonet/pso-protobuf-common),
declared under `deps` in `buf.yaml` and pinned in `buf.lock`. The provider's
own typed error details and `Locale` stay in `net.pso.sra.provider.common.v1`.
The BSR's SDKs contain a module's own files only: **the shared types are a
separate dependency the client adds itself**, at the commit this module's
`buf.lock` names. That keeps one `net.pso.common.v1` on a classpath or in a
module graph when a consumer also talks to another PSO service (the
exchange-rate contract, for one).

**Protos.** A consumer that generates its own code lists the module in its
`buf.yaml`; buf resolves the shared module transitively:

```yaml
version: v2
modules:
  - path: proto
deps:
  - buf.build/psonet/pso-bank-data-provider:v8.1.2
```

**Java and Kotlin.** The BSR serves Maven artifacts from
`https://buf.build/gen/maven`, one per module and plugin. Versions are
`<protoc version>.<n>.<timestamp>.<BSR commit prefix>`; the module page lists
the commit each label points at, and `maven-metadata.xml` in the artifact's
directory lists the versions. Take the provider module and the shared module
at matching commits — the shared one is the commit in this repository's
`buf.lock` at that release:

```kotlin
// build.gradle.kts
repositories {
    maven { url = uri("https://buf.build/gen/maven") }
}
dependencies {
    // The provider API: messages, Kotlin DSL, and the gRPC stubs.
    implementation("build.buf.gen:psonet_pso-bank-data-provider_protocolbuffers_java:<version>")
    implementation("build.buf.gen:psonet_pso-bank-data-provider_protocolbuffers_kotlin:<version>")
    implementation("build.buf.gen:psonet_pso-bank-data-provider_grpc_java:<version>")
    // The shared types the API imports, at the commit the API's buf.lock pins.
    implementation("build.buf.gen:psonet_pso-protobuf-common_protocolbuffers_java:36.1.0.1.20260914110908.065d9a154053")
    implementation("build.buf.gen:psonet_pso-protobuf-common_protocolbuffers_kotlin:36.1.0.1.20260914110908.065d9a154053")
}
```

The shared module defines no services, so it has no `grpc_java` artifact.

**Go.** The BSR's Go module proxy at `buf.build/gen/go` serves one Go module
per module and plugin; the import paths inside them are what the BSR
generated with, so the provider SDK imports the shared SDK's path and both
resolve together:

```sh
go get buf.build/gen/go/psonet/pso-bank-data-provider/protocolbuffers/go@latest
go get buf.build/gen/go/psonet/pso-bank-data-provider/grpc/go@latest
go get buf.build/gen/go/psonet/pso-protobuf-common/protocolbuffers/go@latest
```

A consumer that generates Go itself instead must route the shared module to
the BSR SDK, because the shared module's own `go_package` option names an
unpublished path:

```yaml
# buf.gen.yaml of the consumer
version: v2
managed:
  enabled: true
  override:
    - file_option: go_package_prefix
      value: github.com/example/consumer/gen
    - file_option: go_package_prefix
      module: buf.build/psonet/pso-protobuf-common
      value: buf.build/gen/go/psonet/pso-protobuf-common/protocolbuffers/go
plugins:
  - remote: buf.build/protocolbuffers/go
    out: gen
  - remote: buf.build/grpc/go
    out: gen
```

**Rust.** No registry of generated crates exists for the volo stack this
repository uses, so a Rust consumer does what this repository does: export
the module with its imports and generate locally (`buf export
buf.build/psonet/pso-bank-data-provider:v8.1.2 -o proto`, then volo-build;
see `crates/bdp-idl-build`). A prost/tonic consumer generates with the
community `neoeinstein-prost` and `neoeinstein-tonic` plugins and
`include_imports: true`, since prost has no shared-SDK story.

**Pinning.** Pin the provider module to a release label and take the shared
module at the commit that release's `buf.lock` names. Mixing a newer shared
SDK with an older provider client is safe on the wire — field numbers and
enum values are stable — but can surprise type checkers when the two
disagree on a class. The `main` label moves with every merge and is for
trying the next version, not for a build that has to be reproducible.

## Commitment System (RFC-0003)

The commitment layer provides cryptographic integrity guarantees for
every transaction change streamed to the client.

### How It Works

The server maintains a **Verkle tree** -- an authenticated key-value
structure using KZG polynomial commitments over the BLS12-381 elliptic
curve. Every transaction in the sync scope occupies one leaf:

| | Derivation |
|---|---|
| **Tree key** | `SHA-256(transaction_id)` -- 32-byte deterministic position |
| **Leaf value** | `content_hash(transaction)` -- SHA-256 of `id ‖ bic ‖ name ‖ status ‖ currency ‖ amount ‖ initiation_date ‖ settlement_date ‖ is_spending` |
| **Root commitment** | 48-byte compressed BLS12-381 G1 point -- a single curve element that authenticates the entire tree |

The tree is a variable-depth, 256-ary **stem tree** (RFC-0011): a leaf
commits its 31-byte stem and 256 value slots and sits as high as its stem
is unique, so no two keys ever share a slot. Each internal node stores a
KZG commitment over its 256 children. The KZG SRS comes from a pinned
trusted source, the Ethereum KZG ceremony, configured under
`commitment.srs` and disclosed by digest in the runtime manifest
(RFC-0010); the embedded development SRS is for tests and the mock.

### Proof Generation Per Change

For every `TransactionChange`, two proofs are generated, both against
the two roots the `SyncCommitment` carries (RFC-0010): the whole sync's
changes are collected first, then

```
for each change:  prev_proof ← tree.prove(key)      // under prev_commitment_root:
                                                     //   ADDED: key ABSENT; MODIFIED/REMOVED: old value
for each change:  tree.insert / tree.remove          // apply every mutation
for each change:  curr_proof ← tree.prove(key)      // under commitment_root:
                                                     //   ADDED/MODIFIED: new value; REMOVED: ABSENT
```

Every change therefore carries a proof of what the tree held *before*
the sync and *after* it, and a verifier needs nothing but the two roots.
Absence is a real proof (RFC-0011): the path ends in an empty slot, in a
leaf with another stem, or in a zero slot.

### Proof Verification

Verification is **stateless** -- it requires only the root, key, value,
and proof:

```
verify(root: [u8; 48], key: [u8; 32], value: Option<[u8; 32]>, proof: CommitmentProof) → bool
```

- `value = Some(hash)` -- membership proof: the key maps to this hash
- `value = None` -- non-membership proof: the key is absent (an empty
  slot, another stem's leaf at the end of the path, or a zero slot)

Verification is one KZG multiproof check, independent of the tree size.
It must run under the same SRS the prover used; the prover discloses its
digest in the runtime manifest.

### Tree State Persistence

The tree state (all nodes, KZG commitments, sparse vectors) is
serialized with bincode (format version 2, magic-prefixed; a version-1
state from the earlier fixed-depth layout is migrated on load) and
persisted in `CommitmentStoreKv` keyed by `(consent_id, account_id,
cursor)`. On the next sync, the server loads the tree from the previous
cursor, applies changes, and persists the new state under the outgoing
cursor. Tree state is subject to TTL-based retention.

Alongside it, `SyncHeadStoreKv` keeps one head per account: the number
of commitments emitted (`sequence`), the last cursor and root, and the
lease a running sync holds (RFC-0012). Syncs of one account are
serialized across all instances of a deployment; a second one gets
`ABORTED` and retries.

### What Is NOT Persisted

The commitment tree stores only **opaque SHA-256 hashes**, not raw
transaction data. Transaction content is processed in-flight during
streaming and never written to disk. Even the snapshot store (`SnapshotStoreKv`)
contains only `transaction_id → content_hash` maps.

A raw transaction read (RFC-0021) persists nothing at all, not even
hashes: it reads no snapshot, tree state or sync head and writes none.

## Workspace Crates

### Core Crates

| Crate | Description |
|-------|-------------|
| [`bdp-core`](crates/bdp-core/) | Domain logic: traits, types, orchestration services, error types |
| [`bdp-integration`](crates/bdp-integration/) | Abstract integration traits and domain models (no concrete implementations) |
| [`bdp-grpc`](crates/bdp-grpc/) | gRPC transport layer (volo-grpc), proto definitions, error mapping |
| [`bdp-misc`](crates/bdp-misc/) | Utilities: MCC-based transaction categorization |
| [`bdp-fingerprint`](crates/bdp-fingerprint/) | Client for the cross-provider deduplication fingerprint service (RFC-0020): a record's canonical preimage, the blinded evaluation and the claim per key epoch, the batch seal; wire types and layouts from the service's own `fp-client` |
| [`bdp-exchange-rate`](crates/bdp-exchange-rate/) | Client for the exchange-rate service (RFC-0017): the `ExchangeRateSource` trait, its gRPC implementation over bindings generated at build time from the contract's Buf Schema Registry module — one batch call per page, a per-sync rate cache by validity window, single calls where the service lacks the batch method — and the half-up 18-decimal conversion with its conformance vectors |
| [`bdp-idl-build`](crates/bdp-idl-build/) | Build-script support: `buf export` of a Buf Schema Registry contract, pinned by `buf.lock` or by commit, for volo-build; `BDP_IDL_SOURCE_<MODULE>` exports a local checkout instead while a contract change is unpublished |

### Sync & Commitment Crates

| Crate | Description |
|-------|-------------|
| [`bdp-sync-adapter`](crates/bdp-sync-adapter/) | Composable sync pipeline: snapshot diff, commitment proofs, pagination orchestration |
| [`bdp-sync-commitment`](crates/bdp-sync-commitment/) | Abstract commitment traits (`SyncCommitment`, `SyncCommitmentState`, `CommitmentSupport`, `SyncHeadStore`) and the commitment pipeline stage: per-account lease, proofs against the sync's roots, commitment sequence (RFC-0012) |
| [`bdp-sync-commitment-verkle`](crates/bdp-sync-commitment-verkle/) | Verkle stem tree over KZG/BLS12-381 with membership and absence proofs (RFC-0011); SRS loading from a pinned source with `srs_digest` (RFC-0010) |
| [`bdp-sync-fingerprint`](crates/bdp-sync-fingerprint/) | Fingerprinting pipeline stage: computes each claimed record's cross-provider deduplication fingerprint in the enclave — blind, evaluate, unblind, finalize, claim (RFC-0020) — and proposes the batch seal |
| [`bdp-sync-exchange-rate`](crates/bdp-sync-exchange-rate/) | Settlement-amount pipeline stage (RFC-0017): collects a page's distinct currency-and-instant pairs, fetches their rates once, converts each consumption record into the request's settlement currency and delivers the amount and rate, or the reason it has neither |
| [`bdp-reference-rate`](crates/bdp-reference-rate/) | Central-bank reference check for the exchange-rate stage (RFC-0018): a per-source cache of published rates fetched through a certificate-recording client, warm-started at boot and refreshed hourly; the deterministic route and cross rate a quoted rate is held against; the decorator that warns about or refuses a breach; the per-sync evidence handed to the prover; and the `/tee/reference-certs/{leaf}` endpoint serving the chains the banks presented |
| [`bdp-seal-codec`](crates/bdp-seal-codec/) | Byte layouts the enclave and every verifier must agree on, in one leaf crate: RFC-0008 domain tags, the length-prefixed wire cursor, the settlement statement, the committee handle message and the committee key decoder (RFC-0015); `bdp-sync-prover` and `bdp-sync-validator` both depend on it and on nothing of each other |
| [`bdp-sync-validator`](crates/bdp-sync-validator/) | Standalone sync verification library: commitment proofs under the disclosed SRS, Ed25519 change and commitment signatures (with sequence), runtime manifest and source policy, TEE attestation reports, deployment registrations (Rust + C FFI) |
| [`bdp-sync-prover`](crates/bdp-sync-prover/) | TEE attestation pipeline stage: per-change Ed25519 signing, attestation generation, enclave abstraction trait, verification registry (RFC-0004); the client half of the fingerprint OPRF on arkworks (RFC-0020) |
| [`bdp-tee-boot`](crates/bdp-tee-boot/) | The `tee` configuration section, the enclave profile it selects (`build_enclave`) and the boot sequence the four provider binaries share (`boot_prover`) |
| [`bdp-tee-local`](crates/bdp-tee-local/) | Local/development `EnclaveOperations` implementation using HKDF-derived Ed25519 keys and COSE_Sign1 attestation format |
| [`bdp-tee-snp`](crates/bdp-tee-snp/) | AMD SEV-SNP `EnclaveOperations` profile: in-guest Ed25519 key, one extended attestation report per boot from `/dev/sev-guest`, VCEK→ASK→ARK chain carried to verifiers (RFC-0008) |

### Persistence Crates

| Crate | Description |
|-------|-------------|
| [`bdp-kv-store`](store/bdp-kv-store/) | Backend-agnostic `KvStore` trait with namespace + TTL support and versioned compare-and-swap (`put_if_version`, RFC-0012) |
| [`bdp-kv-store-inmemory`](store/bdp-kv-store-inmemory/) | In-memory `KvStore` backend for testing and development |
| [`bdp-kv-store-sql`](store/bdp-kv-store-sql/) | Postgres-backed `KvStore` backend with per-namespace TTL |
| [`bdp-store`](store/bdp-store/) | Domain store adapters: `ConsentStoreKv`, `SnapshotStoreKv`, `CommitmentStoreKv`, `SyncHeadStoreKv`; the `EnvelopeKvStore` sealing consent records under epoch keys with re-wrap and the `KvEpochLedger` (RFC-0010, RFC-0014); the `KvConsentEraser`; the instance `Heartbeat` (RFC-0012) |

### Provider Implementations

| Crate | Description |
|-------|-------------|
| [`bdp-yapily`](implementations/bdp-yapily/) | Yapily bank aggregator integration (Path A — date-range, snapshot diff) |
| [`bdp-plaid`](implementations/bdp-plaid/) | Plaid bank aggregator integration (Path B — native sync via `/transactions/sync`; the raw read goes through `/transactions/get`) |
| [`bdp-teller`](implementations/bdp-teller/) | Teller bank aggregator integration (Path A — date-range, snapshot diff) |
| [`bdp-mock`](implementations/bdp-mock/) | Demo provider for development and testing |

### Tools

| Crate | Description |
|-------|-------------|
| [`cli`](cli/) | Command-line client for interacting with any provider server |

## Prerequisites

| Tool | Purpose | Install |
|------|---------|---------|
| [Rust](https://rustup.rs/) | Build toolchain | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| [buf](https://buf.build/docs/cli/installation) | Required to build: build scripts export the gRPC contracts from the Buf Schema Registry (`crates/bdp-idl-build`) | `brew install bufbuild/buf/buf` or `mise install` |
| [cargo-audit](https://crates.io/crates/cargo-audit) | Dependency vulnerability scanning (used by security reviews) | `cargo install cargo-audit` |
| [ai-rules](https://github.com/block/ai-rules) | AI agent rule generation | `curl -fsSL https://raw.githubusercontent.com/block/ai-rules/main/scripts/install.sh \| bash` |

After installing, regenerate AI rules:

```bash
ai-rules generate
```

## Quick Start

```bash
# Clone with submodules (if cloning fresh)
git clone --recurse-submodules <repo-url>

# Or initialize submodules after cloning
git submodule update --init --recursive

# Build the entire workspace
cargo build

# Run the demo bank server (in-memory store, gRPC on [::1]:8080)
cargo run -p bdp-mock --bin mock-server -- -vvv

# In another terminal, use the CLI to interact with the server
cargo run -p cli -- consent init \
    --institution mock-bank \
    --country-code GB \
    --installation my-app-01 \
    --redirect-url http://localhost:8081/callback

# Open the authorization URL in a browser, click Authorize, then:
cargo run -p cli -- consent get --consent <CONSENT_ID>
cargo run -p cli -- account list --consent <CONSENT_ID>
# One worldwide day in UTC (RFC-0019): the window is the day, and the
# settlement signs it.
cargo run -p cli -- transaction load \
    --consent <CONSENT_ID> \
    --account <ACCOUNT_ID> \
    --start 2026-09-09 --end 2026-09-10 --worldwide-day 20260909 \
    --settlement-currency EUR

# Verify against a reviewed policy and the release's signed measurements
# (RFC-0013, RFC-0016); add --amd-crl for a SEV-SNP deployment:
curl -fsSLO https://psonet.github.io/bank-data-provider/fragments/attestation-registry-<version>.json
cargo run -p cli -- release verify --registry attestation-registry-<version>.json --signer <release public key>
cargo run -p cli -- transaction load \
    --consent <CONSENT_ID> --account <ACCOUNT_ID> \
    --start 2026-09-09 --end 2026-09-10 --worldwide-day 20260909 \
    --settlement-currency EUR \
    --registry deploy/verifier/registry.example.json \
    --release-fragment attestation-registry-<version>.json \
    --amd-crl milan.crl --require-production

# For Yapily UK consents, extend the reconfirmation deadline:
cargo run -p cli -- consent extend --consent <CONSENT_ID>
```

## Docker

All server binaries can be built as minimal Docker images using MUSL
static linking and `FROM scratch`:

```bash
# Build a single image
docker build \
  --build-arg BIN_NAME=mock-server \
  --build-arg BIN_CRATE=bdp-mock \
  -t bdp-mock-server .

# Or build all three via Docker Compose
docker compose build

# Run
docker compose up mock-server
```

| Service | Build args | Ports (host) |
|---------|-----------|--------------|
| mock-server | `BIN_NAME=mock-server BIN_CRATE=bdp-mock` | 8080, 8081 |
| yapily-server | `BIN_NAME=yapily-server BIN_CRATE=bdp-yapily` | 8082, 8083 |
| plaid-server | `BIN_NAME=plaid-server BIN_CRATE=bdp-plaid` | 8084 |

The images are `FROM scratch` with only the statically linked MUSL binary,
CA certificates, and the embedded docker config (~10-30 MB). The embedded
HOCON defaults bind to `[::1]` (loopback) -- for container connectivity,
provide a config override binding to `[::]` or `0.0.0.0`. See the
[Docker Build Guide](docs/docker-build.md) for configuration and build
details.

## Documentation

| Document | Description |
|----------|-------------|
| [Docker Build Guide](docs/docker-build.md) | Building and running BDP servers as Docker images |
| [New Provider Guide](docs/new-provider-guide.md) | Step-by-step guide for adding a new bank aggregator integration |
| [Data Flow & Classification](docs/data-flow-and-classification.md) | Data at rest, data in transit, and compliance classification |
| [TEE Operations Guide](docs/tee-operations.md) | Starting local and SEV-SNP enclaves, scaling a deployment in and out, attester registration on the L2 enclave registry, advancing the deduplication committee's epoch chain, verifying enclave signatures and proofs, how the store is encrypted, choosing and pinning the KZG SRS, and what happens on concurrent syncs, database restores and cloned instances |

## RFCs

Design documents for the protocol and trust model:

| RFC | Status | Summary |
|-----|--------|---------|
| [RFC-0001: Force Refresh](docs/rfc/0001-get-consent-force-refresh.md) | Implemented | Consent status force refresh from downstream provider. Detects and reconciles drift between local store and bank API when callback delivery fails. |
| [RFC-0002: Delta Sync](docs/rfc/0002-delta-sync-response.md) | Implemented | Cursor-based delta sync with content-hash snapshots. Streams Added/Modified/Removed changes instead of full transaction lists. No PII/PFI persisted -- only opaque SHA-256 hashes stored between syncs. Note: some code examples in the RFC predate RFC-0003 (commitment proofs) and RFC-0005 (orderable cursor). |
| [RFC-0003: Tree Commitment](docs/rfc/0003-tree-commitment.md) | Implemented | Verkle tree commitment for sync integrity. Each change carries pre/post KZG proofs; the stream ends with a `SyncCommitment` containing the tree root. Uses KZG polynomial commitments over BLS12-381. |
| [RFC-0004: TEE RA-TLS](docs/rfc/0004-tee-ra-tls-attestation.md) | Partially Implemented | Trusted Execution Environment attestation via RA-TLS. Proves code integrity (attested binary measurement) and data provenance (TLS terminated inside enclave with certificate pinning), closing the trust chain from bank API to verifier. Implemented: attestation types, `EnclaveOperations` trait, `LocalEnclave`, per-change Ed25519 signing, `TransactionSyncProver` pipeline stage, `EnclaveVerifierRegistry` for multi-enclave verification, proto wire format, client-side verification library (`bdp-sync-validator`). Since then: sealed consent storage (RFC-0010, RFC-0014), upstream CA pinning disclosed in the manifest (RFC-0016), the AMD SEV-SNP backend (RFC-0008, RFC-0009, RFC-0013). Not yet implemented: TDX and Nitro backends. |
| [RFC-0008: TEE Attestation Plane](docs/rfc/0008-tee-attestation-plane.md) | Implemented | Enclave identity hygiene, one IDENTITY report per boot, domain-separated and session-bound signatures, attested runtime manifest, AMD SEV-SNP profile with verifier policy engine, attester certification of the enclave key, on-chain registration of deployments in the L2 `EnclaveRegistry`. Five stacked stages and an addendum. |
| [RFC-0009: Stable Enclave Identity](docs/rfc/0009-stable-enclave-identity.md) | Implemented | Keeps the SEV-SNP enclave key across restarts and shares it across instances: sealed identity cache under `SNP_GET_DERIVED_KEY`, RA-TLS between instances, key distribution to attested joiners with the peer allow-list disclosed in the runtime manifest. |
| [RFC-0010: Verkle SRS Provenance and the Token Store Envelope](docs/rfc/0010-srs-provenance-and-store-envelope.md) | Implemented | Replaces the compiled-in development SRS with one fetched from a pinned trusted source (the Ethereum KZG ceremony) and disclosed by digest in the runtime manifest, so verifiers check RFC-0003 proofs under the same SRS; then seals provider tokens at rest under an enclave-derived key. Two stacked stages. |
| [RFC-0011: Verkle Stem Tree](docs/rfc/0011-verkle-stem-tree.md) | Implemented | Replaces the fixed four-level tree with a variable-depth stem tree so no two keys share a slot, adds true non-membership proofs (empty slot, foreign stem, zero slot), migrates version-1 state, and has every ADDED change prove the key was absent before. Two stacked stages. |
| [RFC-0012: State Continuity](docs/rfc/0012-state-continuity.md) | Implemented | Versioned compare-and-swap in the KV layer; one sync per account at a time across a deployment (lease), a per-account commitment sequence on the wire so forks and equivocation are visible, refusal of a store that went backwards, and quarantine of a cloned or restored instance. Three stacked stages. |
| [RFC-0013: Hardware and Verifier Readiness](docs/rfc/0013-hardware-and-verifier-readiness.md) | Implemented | Fetches the SEV-SNP certificate chain from AMD's KDS when the host provisions none; a verifier registry file for trusted attesters, measurements, TCB floors and SRS digests; release-published launch measurements of the reference and Kata (`kata-qemu-snp`) guest profiles. Three stacked stages. |
| [RFC-0014: Erasure and Key Rotation](docs/rfc/0014-erasure-and-key-rotation.md) | Implemented | Epoch keys for the consent store envelope with in-place re-wrap and epoch retirement, cascading erasure of a deleted consent's snapshots, tree states and sync heads, and a retention janitor for consents that can no longer produce data. Two stacked stages. |
| [RFC-0016: Verifier Trust Conditions](docs/rfc/0016-verifier-trust-conditions.md) | Implemented | The conditions under which a verifier trusts an enclave signature: the deployment's jurisdiction and exclusively-trusted upstream CA disclosed in the manifest and checked by the production policy; release-signed release measurements; the AMD CRL verified and consulted, chip ids revocable by the verifier, and pinned local-profile signing keys. Three stacked stages. |
| [RFC-0015: The Batch Seal](docs/rfc/0015-batch-seal.md) | Implemented (BDP side) | One enclave signature per sync, over the totals of a seal per claim pool: the `BatchSeal` aligned with the commitment (no duplicate identity, no private key on the wire), the committee's handle verified in the enclave under the key and hash-to-curve tag the fingerprint service delivers with each seal — nothing about the committee is configured — with that key disclosed on the wire, the pool epoch's directory entry carried beside it so L2 can check the key against its own epoch chain (the pool epoch since RFC-0019), and the batch's contents (`count`, `f_fold`) certified by the committee and disclosed with the seal; the attester key as the organisation's credential. |
| [RFC-0019: Settlement Day](docs/rfc/0019-settlement-day.md) | Accepted, in progress (BDP side implemented) | The submitter names the day a sync settles under and the enclave signs it, checking the window against it and requiring days to move forward along a cursor chain under an enclave-held cursor MAC; nothing settled after the window is claimed, and how old a record may be is the fingerprint service's per-record refusal. The committee certifies each claim pool under its own epoch's key and states no day (handle v4). Revises RFC-0015's day, handle and signing epoch. |
| [RFC-0020: Enclave-Side Fingerprint](docs/rfc/0020-enclave-side-fingerprint.md) | Implemented | The enclave canonicalizes, blinds, unblinds and finalizes each record's fingerprint; the fingerprint service evaluates blinded points and records the fingerprints, and receives no transaction field. The epoch calendar is disclosed in the runtime manifest (schema 8). Revises RFC-0015's and RFC-0019's claim path. |
| [RFC-0021: Raw Transactions](docs/rfc/0021-raw-transactions.md) | Implemented | `ListRawTransactions`: a date-range read of one account beside the sync, with every transaction of the range and its direction (inflow or outflow). No side effects: no cursor, no sync state, no conversion, no claim. Nothing in the response is signed, so raw records are for display only. Plaid is read through `/transactions/get`, apart from the stored `/transactions/sync` stream. |
| [RFC-0023: Settlement Claim](docs/rfc/0023-settlement-claim.md) | Implemented | The enclave signs the claim a consumer makes with a settled sync (tag `0x1A`): the certified total, its currency and the day, bound to the settlement's context and id and to the referrer the request named (`ListTransactionsRequest.referrer`), so the party that carries the claim to a verifier cannot change any of them. `BatchSettlement` carries the echoed `referrer` and `claim_sig`. |
| [RFC-0005: Orderable Cursor](docs/rfc/0005-orderable-cursor.md) | Draft (Partially Implemented) | Replaces opaque `type Cursor = String` with a structured cursor whose serialized form is lexicographically ordered by sync time (big-endian timestamp + sequence). Enables range-scanned GC for snapshot and commitment stores, `load_latest` for tree state, and domain-level HMAC integrity. Already implemented: cursor-keyed storage in `SyncCommitmentStore` and `SnapshotStore`, `NO_CURSOR` sentinel, TTL-based retention. Pending: structured `Cursor` type with big-endian encoding, `load_latest` / `gc` store methods, domain-level HMAC. |

### Consent Extension

The consent extension feature adds lightweight PSD2 reconfirmation to
the consent lifecycle. It is not a numbered RFC but is described in
`.work/feat-consent-extension-yapily/design/solution-rfc.md`. Key
additions: `ConsentFeature` enum (provider-agnostic capability
discovery), `ExtendConsent` gRPC RPC, `DomainError::NotSupported` and
`DomainError::ConsentFeatureNotSupported` error variants, and
`consent.max_confirmation_age_secs` configuration key. Yapily UK OBIE
consents automatically receive the `EXTENSION` feature flag.

Together, these RFCs build a layered trust model: RFC-0002 provides
efficient sync, RFC-0003 adds cryptographic commitment to sync results,
RFC-0004 proves that the committed data originates from the real
bank API running unmodified code, and RFC-0005 will add orderable
cursors for efficient state management and garbage collection.

## Testing

```bash
# Run all tests
cargo test

# Run tests for a specific crate
cargo test -p bdp-core
cargo test -p bdp-store
cargo test -p bdp-mock
```

### Build cache

Every distinct package selection (`-p`), feature set, `RUSTFLAGS` value and
toolchain is a separate build variant under `target/`, and cargo never
prunes the ones no longer in use. Prefer `--workspace` invocations and
filter at run time (`cargo nextest run --workspace -E 'package(bdp-core)'`),
and put lint flags on the tool (`cargo clippy -- -D warnings`) rather than
in `RUSTFLAGS`, which rebuilds every dependency into a new variant.

Dev builds keep no incremental cache and only line-table debuginfo (see
`[profile.dev]` in `Cargo.toml`); `CARGO_INCREMENTAL=1` re-enables the cache
for a session. To reclaim space without recompiling dependencies:

```bash
# Drop every variant of the workspace crates; dependencies stay cached
cargo clean --workspace
```

## AI-Assisted Development

AI-assisted development is an accepted and encouraged workflow for this
project. Coding rules for AI agents are maintained in the `ai-rules/`
directory and automatically generated into agent-specific formats.

### Supported Agents

| Agent | Rule File | Format |
|-------|-----------|--------|
| [Claude Code](https://docs.anthropic.com/en/docs/claude-code) | `CLAUDE.md` (symlink) | Markdown |

### Setup

Install the [ai-rules](https://github.com/block/ai-rules) CLI and
regenerate whenever rules change:

```bash
# Install ai-rules CLI
curl -fsSL https://raw.githubusercontent.com/block/ai-rules/main/scripts/install.sh | bash

# Generate agent-specific rule files (CLAUDE.md, .cursor/rules/*.mdc)
ai-rules generate
```

Generated files (`CLAUDE.md`, `.cursor/rules/`) are gitignored and must
be regenerated locally after cloning. The source of truth is always the
Markdown files in `ai-rules/`.

### Editing Rules

1. Edit the relevant `.md` file in `ai-rules/`.
2. Run `ai-rules generate` to regenerate agent-specific files.
3. Commit only the source `.md` files -- generated output is gitignored.
