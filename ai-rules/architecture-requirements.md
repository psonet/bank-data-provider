---
description: Strict architectural requirements for all new code — each requirement has an enforcement status
alwaysApply: true
---

# Architectural Requirements

Every requirement below applies to all new code. Each is tagged with its
current enforcement status:

| Tag | Meaning |
|-----|---------|
| `[COMPILER]` | Rust type system or Cargo resolver blocks violations |
| `[LINT-DENY]` | Clippy deny-level lint blocks build |
| `[LINT-WARN]` | Clippy warn-level lint emits warning |
| `[TEST]` | Existing unit or integration tests catch violations |
| `[CONVENTION]` | Documented rule enforced by code review only |
| `[NOT ENFORCED]` | Identified requirement with no enforcement mechanism yet |

---

## 1. Dependency & Isolation

### REQ-D1: Inward dependency direction `[COMPILER]`

Dependencies flow inward toward `bdp-integration`. No core or
integration crate may depend on an implementation or store-backend
crate. Provider implementations and store backends are injected via
generics at the binary level.

Cargo resolver v2 enforces this: a `use` of an undeclared dependency
fails compilation.

### REQ-D2: Store namespace isolation `[CONVENTION]`

Each domain store trait (`SnapshotStore`, `SyncCommitmentStore`,
`ConsentStore`) **owns** its key namespace. No code outside the trait's
implementation may construct raw keys into that namespace.

The `KvStore` trait is the low-level primitive; domain stores in
`bdp-store` mediate all access. Direct `KvStore::get`/`put` calls with
hand-crafted keys are forbidden outside `bdp-store` implementations.

### REQ-D3: Capability-scoped store access `[COMPILER]`

No pipeline stage or integration code may depend on `KvStore` directly.
All persistence goes through domain store traits. The `bdp-store` crate
is the only crate that depends on `bdp-kv-store`.

Currently enforced via Cargo dependency declarations: sync and core
crates do not list `bdp-kv-store` in their `[dependencies]`.

### REQ-D4: No unsafe code `[LINT-DENY]`

`unsafe_code` is denied workspace-wide via clippy. All crates inherit
this lint. Exception: `bdp-sync-validator` C FFI boundary (`cdylib`)
if explicitly approved.

### REQ-D5: No debug macros in production `[LINT-DENY]`

`dbg_macro`, `print_stdout`, and `print_stderr` are denied
workspace-wide. Use `tracing` for all diagnostic output.

---

## 2. Pipeline Contracts

### REQ-P1: Fixed stage ordering `[CONVENTION]`

The pipeline stages **must** be composed in this exact order. Reordering
stages is a protocol-breaking change requiring an RFC:

1. `TransactionIntegration` (or native `TransactionSyncIntegration`)
2. `TransactionSyncAdapter` (only for date-range providers)
3. `TransactionSyncCommitment`
4. `TransactionSyncProver`
5. `TransactionSyncOrchestrator`

Inserting, removing, or reordering a stage requires an RFC.

### REQ-P2: Stage pre/post-conditions `[TEST]` `[CONVENTION]`

Each pipeline stage must satisfy documented invariants at its boundary:

| Stage | Pre-condition | Post-condition | Invariant |
|-------|--------------|----------------|-----------|
| `TransactionSyncAdapter` | Raw `DataBatch` from provider | All changes are `Added`, `Modified`, or `Removed` | `seen_ids ∪ removed_ids = previous_snapshot.keys()` for the final batch |
| `TransactionSyncCommitment` | `TransactionChange` stream | Every change has `prev_proof` + `curr_proof` | Replaying changes against `prev_root` produces `curr_root` |
| `TransactionSyncProver` | `CommitmentChange` stream | Every change has a valid Ed25519 signature | `verify(public_key, signing_payload(change), signature)` holds |
| `TransactionSyncOrchestrator` | Proved changes | Changes streamed via bounded channel | All changes forwarded; none dropped or reordered |

Snapshot diff equivalence tests and commitment guard integration tests
partially enforce these. Full invariant coverage is a goal.

### REQ-P3: Trait dependency graph `[COMPILER]`

Each stage's generic bounds are fixed:

| Stage | Requires | Produces |
|-------|----------|----------|
| `TransactionSyncAdapter<T, S>` | `T: TransactionIntegration`, `S: SnapshotStore` | `TransactionSyncIntegration<Change=TransactionChange>` |
| `TransactionSyncCommitment<B, SS, T>` | `B: TransactionSyncIntegration<Change=TransactionChange>`, `SS: SyncCommitmentStore`, `T: SyncCommitment + SyncCommitmentState` | `TransactionSyncIntegration<Change=CommitmentChange>` |
| `TransactionSyncProver<B, E>` | `B: TransactionSyncIntegration<Change=CommitmentChange>`, `E: EnclaveOperations` | `TransactionSyncIntegration<Change=SignedChange>` |
| `TransactionSyncOrchestrator<C, B>` | `C: ConsentOperations`, `B: TransactionSyncIntegration` | `SyncHandle` |

The compiler enforces these bounds: mismatched associated types cause
type errors.

### REQ-P4: No per-session mutable state in `&self` `[COMPILER]`

Pipeline stages hold `Arc` references to shared immutable
infrastructure. All mutable state flows through `BatchInfo` /
`BatchLoadingState` types. Rust's borrow checker enforces this for
shared references.

### REQ-P5: Registered invariants `[TEST]`

The following invariants should be checked in integration tests:

1. **Snapshot completeness**: After sync, `new_snapshot.keys()` contains
   exactly the mutable transaction IDs from the current fetch.
2. **Tree consistency**: `tree.len()` equals the number of live
   transactions (Added or Modified, not Removed) across all syncs.
3. **Commitment continuity**: `prev_commitment_root` in `BatchCommitment`
   equals the previous sync's `commitment_root` (or identity for
   initial sync).
4. **Signing coverage**: Every `CommitmentChange` in `Finished` has a
   corresponding `SignedChange`. No change is unsigned.
5. **Proof completeness**: Replaying all changes against `prev_root`
   produces exactly `curr_root`.

Partially enforced by existing tests in `bdp-sync-adapter`,
`bdp-sync-commitment-verkle`, and `bdp-sync-commitment/tests/`.

---

## 3. Determinism & Serialization

### REQ-DS1: Determinism boundary `[CONVENTION]`

All code in the sync pipeline path (from
`TransactionIntegration.load_batch` through
`TransactionSyncProver.load_changes`) that affects the commitment root
or signing payload **must be deterministic given the same inputs**:

- Content hash computation: field-order-deterministic.
- Tree insert/remove ordering: sequential per-change.
- Serialization for store persistence: deterministic (bincode).
- Wall-clock time: only in cursor construction (RFC-0005), never in
  commitment paths.

### REQ-DS2: Canonical serialization for crypto paths `[CONVENTION]`

Any data entering a cryptographic computation (content hash, signing
payload, commitment key/value) must use canonically deterministic
serialization:

- Content hash: fixed field order with length prefixes.
- Signing payload: fixed field order with length prefixes.
- Tree state serialization: identical bytes for identical tree contents
  regardless of insertion order.
- **Never** use `HashMap` serialization directly in crypto paths
  (iteration order is non-deterministic).

### REQ-DS3: No floating point in crypto paths `[CONVENTION]`

No floating point arithmetic in any code path that contributes to
commitment computation or signing payload construction. All monetary
values use the `Money` type (integer `units` + integer `atto`).

---

## 4. Failure & Recovery

### REQ-F1: Write-on-finish semantics `[CONVENTION]`

Store mutations (`snapshot_store.store()`, `commitment_store.store()`)
must happen **only** in the `BatchLoadingState::Finished` branch, never
in `HasMore`. If the pipeline fails before the final batch, no state is
persisted. The next sync retries from the previous cursor's state.

### REQ-F2: Commitment tree rollback `[CONVENTION]`

If the pipeline fails mid-sync, the commitment tree state from the
previous cursor remains intact. Tree state shares the same
write-on-finish semantics as snapshots.

### REQ-F3: Partial channel consumption `[CONVENTION]`

If the orchestrator's `mpsc::Receiver` is dropped (client disconnect),
the spawned pagination task must detect the closed channel and stop. No
state is persisted for an incomplete sync.

### REQ-F4: No unimplemented or panic in library code `[LINT-DENY]` `[LINT-WARN]`

`unimplemented!()` is denied workspace-wide. `panic!()` and
`unwrap_used` are warned. Library code must return `Result` or
`DomainError`. `.expect()` is permitted only at binary startup
boundaries with a descriptive message.

---

## 5. State Management

### REQ-S1: State versioning `[NOT ENFORCED]`

Every serialized state format must include a version byte or tag as the
first byte of the serialized payload. When the format changes, increment
the version. Deserializers read the version byte first and dispatch to
the appropriate parser.

Formats currently lacking explicit versioning:
- `Snapshot` (`HashMap<String, [u8; 32]>`) — bincode, no header
- `VerkleTreeState` — bincode + ark-serialize, no header
- `ConsentRecord<D>` — bincode, no header
- `Cursor` (RFC-0005 proposes a version byte, not yet implemented)
- Provider binary cursors (Plaid, Yapily) — implicit version via HMAC
  key name only

### REQ-S1a: Migration strategy per data category `[NOT ENFORCED]`

Data formats fall into three categories with different migration rules:

**Category A — Ephemeral stores (snapshots, sync_state):**
Migration strategy: **passive TTL-based expiry**. New code writes the
new format; reads must support both old and new formats (dual-version
deserialization). Old entries expire naturally via RocksDB TTL (default
21 days). After one TTL cycle, all data is in the new format. No
explicit rewrite migration is needed.

Rules:
- The deserializer must try the current version first, then fall back
  to the previous version.
- The serializer always writes the current (newest) version.
- Both versions must be supported for at least one full TTL period
  after deployment.
- The old-format fallback path may be removed only after confirming
  no old-format data remains (i.e., TTL has elapsed since the last
  old-format write).

**Category B — Persistent stores (consent_records, pending_index):**
Migration strategy: **explicit migration**. These stores have no TTL,
so old data persists indefinitely. When the format changes:

1. Add a `migrate_v{N-1}_to_v{N}` function.
2. Run migration at startup or as a one-time administrative operation
   that scans all keys, deserializes with the old format, re-serializes
   with the new format, and overwrites.
3. The migration must be **idempotent** — running it twice produces
   the same result.
4. Until migration is complete, reads must support both formats
   (dual-version deserialization).

**Category C — Client-held cursors:**
Migration strategy: **dual-version support with graceful rejection**.
Cursors are opaque tokens held by external clients. When the format
changes:

1. New cursors are issued in the new format.
2. Old cursors received from clients must be decoded using the old
   format (dual-version deserialization) for a transition period.
3. If an old cursor cannot be decoded (e.g., after store data it
   references has expired), return `DomainError::InvalidCursor` and
   the client resumes from `StartDate` or `NO_CURSOR`.
4. The transition period should be at least as long as the TTL for
   the data the cursor references (21 days default).

### REQ-S2: Bootstrap contract `[CONVENTION]`

A fresh instance has empty stores. The first sync for any
`(consent_id, account_id)` uses `NO_CURSOR` / `INITIAL_CURSOR`:

- `SnapshotStore.load()` returns `None` → adapter treats as initial
  sync (all transactions are `Added`).
- `SyncCommitmentStore.load()` returns `None` → new empty tree via
  `SyncCommitment::new()`.
- No explicit initialization step is required beyond providing valid
  store backends.

### REQ-S3: KvStore backend contract compliance `[TEST]`

All `KvStore` backend implementations must pass the contract tests in
`bdp-kv-store::test_utils`:

- `test_basic_roundtrip`
- `test_get_missing_returns_none`
- `test_put_overwrites`
- `test_delete`
- `test_delete_missing_is_noop`
- `test_list_all`
- `test_list_all_empty`

---

## 6. Interface Design

### REQ-I1: Trait-based abstraction `[COMPILER]`

When a pipeline stage needs capabilities from another component, it
must depend on a **trait**, never a concrete type. The compiler enforces
this through generic bounds on pipeline stage structs.

### REQ-I2: Minimum surface area `[CONVENTION]`

Traits should expose the minimum surface area needed. If a stage depends
on a trait with N methods but only uses M < N, consider splitting into a
narrower trait.

Current audit:
- `ConsentOperations`: 5 methods. The orchestrator only uses
  `get_auth_token`. Consider a narrower `AuthTokenProvider`.
- `SnapshotStore`: 2 methods (load/store). Already minimal.
- `SyncCommitmentStore`: 2 methods (load/store). Already minimal.

### REQ-I3: Async traits via RPITIT `[CONVENTION]`

Use return-position `impl Trait` in traits for async methods. Never use
the `#[async_trait]` macro.

### REQ-I4: Error types with structured context `[CONVENTION]`

Define error enums with `#[derive(thiserror::Error)]`. Each variant
carries structured context fields, not just strings. Domain errors use
`DomainError` from `bdp-integration`.

### REQ-I5: Error codespace `[NOT ENFORCED]`

Each `DomainError` variant should map to a stable numeric code for
programmatic consumption:

| Variant | Code | gRPC Status |
|---------|------|-------------|
| `BankNotSupported` | 1001 | `NOT_FOUND` |
| `PendingConsentExists` | 1002 | `ALREADY_EXISTS` |
| `ConsentNotFound` | 1003 | `NOT_FOUND` |
| `InvalidConsentStatus` | 1004 | `FAILED_PRECONDITION` |
| `ConsentTokenUnavailable` | 1005 | `FAILED_PRECONDITION` |
| `InvalidCursor` | 2001 | `INVALID_ARGUMENT` |
| `InvalidRequest` | 2002 | `INVALID_ARGUMENT` |
| `ProviderError` | 3001 | `UNAVAILABLE` |
| `CommitmentError` | 4001 | `INTERNAL` |
| `Internal` | 5001 | `INTERNAL` |

---

## 7. Concurrency & Request Handling

### REQ-C1: Send + Sync on all public traits `[COMPILER]`

Every public trait and its associated types must be bounded with
`Send + Sync`. This enables safe concurrent request handling across
Tokio tasks. The compiler rejects `tokio::spawn` of futures that
capture non-`Send` types.

All current traits (`TransactionIntegration`, `TransactionSyncIntegration`,
`ConsentIntegration`, `SnapshotStore`, `SyncCommitmentStore`,
`EnclaveOperations`, `KvStore`, etc.) satisfy this.

### REQ-C2: Bounded channels only `[CONVENTION]`

All `tokio::sync::mpsc` channels must be **bounded**. Unbounded channels
(`mpsc::unbounded_channel()`) are forbidden — they defeat backpressure
and risk memory exhaustion under load.

Current buffer size: `CHANNEL_BUFFER = 16` for both pipeline change
streams and gRPC response streams.

### REQ-C3: Per-request task isolation `[CONVENTION]`

Each gRPC request runs in its own `tokio::spawn`ed task with its own
channel pair. No shared mutable state between concurrent request tasks.
All cross-request shared state must use `Arc<T>` with interior
mutability only via `RwLock` (never `RefCell`).

### REQ-C4: No RefCell in production code `[CONVENTION]`

`RefCell` provides non-thread-safe interior mutability. It must never
appear in production code. Use `tokio::sync::RwLock` for async contexts
or `std::sync::RwLock` for synchronous contexts when interior
mutability is required.

### REQ-C5: RwLock only for store backends `[CONVENTION]`

`tokio::sync::RwLock` is permitted only in store backend
implementations (e.g., `InMemoryBackend`) and short-lived caches
(e.g., JWK key cache). Pipeline stages and core logic must not hold
`RwLock` — all state flows through `BatchInfo` types.

### REQ-C6: Backpressure at provider API boundary `[CONVENTION]`

Provider API clients (Yapily, Plaid) must implement retry with
exponential backoff for rate-limit responses (HTTP 429). Current
implementation: 3 retries, 1s initial backoff, 16s max backoff.

New provider implementations must follow this pattern.

---

## 8. Data Privacy (PII / PFI)

### REQ-DP1: No PII or PFI at rest `[CONVENTION]`

Raw transaction data (merchant names, amounts, dates, BICs) and account
data (names, IBANs, masks) must **never** be persisted to any store.

What is stored:
- **Snapshots**: `HashMap<String, [u8; 32]>` — transaction ID to
  SHA-256 content hash only. One-way, non-reversible.
- **Commitment tree state**: KZG commitments (BLS12-381 G1 points) and
  SHA-256 leaf values. No raw data.
- **Consent records**: Metadata + provider credentials (tokens). No
  transaction or account data.

Transaction and account data flows in-memory only during gRPC streaming.

### REQ-DP2: No PII or PFI in logs `[CONVENTION]`

Logging must never include:
- Transaction details (names, amounts, dates)
- Account details (names, IBANs, masks, URNs)
- Auth/consent tokens or API credentials

Permitted in logs: `consent_id`, `account_id`, `bank_id`,
`installation_id`, change counts, batch numbers, cursor identifiers,
commitment roots (hex-encoded hashes).

### REQ-DP3: No PII or PFI in URL parameters `[CONVENTION]`

No sensitive data in URL query parameters or path segments. URL
parameters are visible in server logs, browser history, and referrer
headers. Provider API calls must use request bodies or headers for
sensitive data.

### REQ-DP4: Credential storage isolation `[CONVENTION]`

Provider credentials (OAuth tokens, access tokens) are stored only
in the `consent_records` column family within the `provider_data`
field. They must not be cached, duplicated, or stored in any other
location. Credentials are retrieved per-request via
`ConsentService::get_auth_token()`.

### REQ-DP5: Secret redaction in Debug impls `[CONVENTION]`

Any config struct containing secrets (API keys, tokens, sealing keys)
must implement a custom `Debug` trait that redacts the secret fields
as `[REDACTED]`. This prevents accidental exposure in log output.

Currently implemented for Plaid config. Required for all provider
configs.

### REQ-DP6: Content hash is one-way `[TEST]`

The `content_hash()` function uses SHA-256 with fixed field order and
length prefixes. It is computationally infeasible to recover original
transaction data from the hash. The hash covers: `id`, `bic`, `name`,
`status`, `amount` (currency, base, atto), `initiation_date`,
`settlement_date`, `is_consumption`.

Determinism and field sensitivity verified by existing tests.

---

## 9. Security & Secrets

### REQ-SEC1: Sealing key validation at startup `[CONVENTION]`

The TEE sealing key (32-byte hex) must be validated at startup.
Invalid hex encoding or incorrect length causes an immediate panic
(startup boundary). The default all-zeros key is for development
only — production deployments must override it.

### REQ-SEC2: Domain-separated key derivation `[CONVENTION]`

All cryptographic keys derived from the sealing key must use
domain-separated HKDF info strings:
- Ed25519: `"bdp-enclave-ed25519-v1"`
- P-384: `"bdp-enclave-p384-attestation-v1"`

New key derivations must use unique, versioned info strings to prevent
cross-protocol key reuse.

### REQ-SEC3: gRPC input validation `[CONVENTION]`

All gRPC handler methods must validate inputs before processing:
- Required string fields must not be empty.
- Timestamps must be valid (checked via `Utc.timestamp_opt()`).
- Cursors are opaque strings passed through — no raw parsing in the
  transport layer.

Invalid inputs must return appropriate gRPC status codes
(`INVALID_ARGUMENT`) with typed error details.

### REQ-SEC4: HTTPS enforcement for callbacks `[CONVENTION]`

Provider configurations that accept callback or webhook URLs must
validate that URLs use HTTPS in production. Plaid currently enforces
this via `config.validate()` at startup. All providers with external
callbacks must follow this pattern.

### REQ-SEC5: Attestation report binding `[CONVENTION]`

TEE attestation report data (64 bytes) must bind the commitment root
to the enclave identity:
- Bytes `[0..32]`: `SHA-256(commitment_root)`
- Bytes `[32..64]`: Ed25519 public key

This binding prevents attestation replay and ensures the report covers
exactly the data that was signed. Changes to the binding format require
an RFC.

### REQ-SEC6: No secret material in error messages `[CONVENTION]`

Error types and `DomainError` variants must never include secret
material (keys, tokens, HMAC values) in their `Display` or `Debug`
output. Error messages may include metadata identifiers (consent_id,
account_id) but never credentials.

---

## 10. Resource Limits & Retention

### REQ-RL1: Bounded channel buffers `[CONVENTION]`

All inter-task channels use a fixed buffer size (`CHANNEL_BUFFER = 16`).
Changing this value affects memory usage and latency characteristics.
Changes require justification and documentation.

### REQ-RL2: TTL-based data retention `[CONVENTION]`

Snapshot and commitment tree state use RocksDB native per-column-family
TTL (default: 21 days, configurable via `commitment.retention_days`).
Expired entries are removed automatically during compaction.

Consent records have no TTL — they persist until explicit revocation.

New column families storing ephemeral data must specify a TTL.

### REQ-RL3: Startup-fast-fail `[CONVENTION]`

Invalid configuration must cause an immediate panic at startup,
not a runtime error during request handling. This includes:
- Invalid sealing key hex encoding or length
- Invalid URLs (callback, webhook)
- Missing required HOCON fields
- Failed RocksDB open

Use `.expect("descriptive message")` at startup boundaries only.

---

## 11. Protobuf & Wire Format Evolution

### REQ-PB1: No field number reuse `[CONVENTION]`

Protobuf field numbers must never be reused within a message, even
after removing a field. Removed fields must be declared with
`reserved` to prevent accidental reuse:

```protobuf
reserved 6, 8;
reserved "old_field_name";
```

### REQ-PB2: Append-only field additions `[CONVENTION]`

New fields must be added at the end of existing messages with the next
available field number. Inserting fields between existing numbers is
forbidden — it risks breaking clients that use positional decoding.

### REQ-PB3: No breaking RPC changes `[CONVENTION]`

Breaking changes to gRPC service definitions (removing RPCs, changing
request/response types, altering streaming direction) require a new
package version (`v2`). Non-breaking additions (new RPCs, new optional
fields) may be added to the existing version.

### REQ-PB4: Proto3 semantics only `[CONVENTION]`

All protobuf definitions must use `syntax = "proto3"`. No `required`
fields (proto2). Use `optional` keyword explicitly for fields that
need presence tracking. All field defaults follow proto3 zero-value
semantics.

### REQ-PB5: Error detail typing `[CONVENTION]`

gRPC errors must include typed error detail messages packed as
`google.protobuf.Any` in the `grpc-status-details-bin` trailer.
Raw string error messages in gRPC status are insufficient — clients
must be able to programmatically distinguish error types. Error types
are declared via `method_errors` option annotations on service RPCs.

---

## 12. Idempotency

### REQ-ID1: Store write idempotency `[CONVENTION]`

All `KvStore::put()` operations are idempotent — writing the same
key-value pair twice produces the same result. Domain stores must
preserve this property. If a store write includes side effects
(e.g., index updates), those side effects must also be idempotent.

### REQ-ID2: Consent state machine `[CONVENTION]`

Consent status transitions follow a strict state machine. Only the
following transitions are valid:

```
AwaitingAuthorization → Authorized     (on successful bank redirect)
AwaitingAuthorization → Error          (on failed bank redirect)
Authorized           → Revoked        (on explicit revoke)
Authorized           → Expired        (on provider-reported expiry)
Authorized           → ReauthRequired (on provider auth failure)
ReauthRequired       → Authorized     (on successful re-auth)
```

Invalid transitions must return `DomainError::InvalidConsentStatus`.
Duplicate transitions to the same state (e.g., revoking an already-
revoked consent) must be rejected, not silently accepted.

### REQ-ID3: Sync replay safety `[CONVENTION]`

Replaying a sync with the same cursor must produce the same set of
changes (given unchanged provider data). The pipeline must not produce
duplicate changes, skip changes, or corrupt state when the same cursor
is used for multiple sync attempts.

This is guaranteed by the write-on-finish semantics (REQ-F1): if the
previous sync completed, the cursor advances; if it failed, the same
cursor retries from the same snapshot/tree state.

### REQ-ID4: Consent initialization deduplication `[CONVENTION]`

`initialize_consent` must check for an existing pending consent for
the same `(installation_id, bank_id)` pair before creating a new one.
If a pending consent exists, return `DomainError::PendingConsentExists`
rather than creating a duplicate.

---

## 13. Provider Implementation Contract

### REQ-PR1: Required trait implementations `[COMPILER]`

Every provider must implement one of two integration paths:

**Path A** (date-range providers like Yapily):
- `ConsentIntegration`
- `AccountIntegration`
- `TransactionIntegration`
- Pipeline wired through `TransactionSyncAdapter`

**Path B** (native sync providers like Plaid):
- `ConsentIntegration`
- `AccountIntegration`
- `TransactionSyncIntegration` (directly, bypassing adapter)

The compiler enforces trait implementation via generic bounds on the
pipeline composition.

### REQ-PR2: Provider data type constraints `[COMPILER]`

Provider-specific data stored in `ConsentRecord<D>` must satisfy:
`D: Clone + Send + Sync + Debug + Serialize + DeserializeOwned`.

The `Debug` impl must redact any credentials (REQ-DP5).

### REQ-PR3: Cursor integrity `[CONVENTION]`

Provider cursors must include an HMAC for tamper detection. The HMAC
key should be a versioned string (e.g., `"plaid-cursor-integrity-key-v1"`).
Cursors must also include a scope hash binding them to a specific
`(consent_id, account_id)` pair to prevent cross-scope replay.

### REQ-PR4: Configuration requirements `[CONVENTION]`

Every provider implementation must have:
- `resources/default.conf` — embedded defaults compiled into the binary
- `config.example.conf` — documented example for operators
- A config struct with `Deserialize` + validated at startup (REQ-RL3)
- Callback/webhook URLs validated for HTTPS (REQ-SEC4) if applicable

### REQ-PR5: Provider API error mapping `[CONVENTION]`

Provider-specific API errors must be mapped to `DomainError` variants,
never exposed as raw HTTP status codes or provider error strings to
gRPC clients. Provider error details may be logged (without PII) but
the gRPC response must use typed domain errors.

### REQ-PR6: External API mocking `[CONVENTION]`

All provider integration tests must use `wiremock` for external HTTP
API mocking. Tests must not make real network calls. Mock responses
must cover both success paths and error paths (rate limiting, auth
failure, malformed responses).

---

## 14. Testing Requirements

### REQ-T1: Test placement `[CONVENTION]`

- **Unit tests**: co-located with source in `#[cfg(test)] mod tests {}`
  at the bottom of each source file.
- **Integration tests**: in the crate's `tests/` directory when they
  span multiple modules or require cross-crate composition.
- **Benchmarks**: in the crate's `benches/` directory using `criterion`.

### REQ-T2: Mandatory test coverage `[CONVENTION]`

The following must have tests:

- Every public trait implementation (at least one happy path and one
  error path per method).
- All `KvStore` backends via contract tests (REQ-S3).
- All crypto operations: content hashing, signing payload construction,
  tree insertion/removal, proof generation/verification.
- All `DomainError` → gRPC status code mappings.
- Consent state machine transitions (valid and invalid).
- Cursor encoding/decoding roundtrips with tamper detection.

### REQ-T3: Test naming convention `[CONVENTION]`

All test functions must be prefixed with `test_` and use descriptive
snake_case names describing the scenario and expected outcome:

```rust
#[test]
fn test_diff_initial_sync_all_added() { ... }

#[tokio::test]
async fn test_revoke_already_revoked_returns_error() { ... }
```

### REQ-T4: Test fixture minimalism `[CONVENTION]`

Test helper functions (`make_tx()`, `make_record()`, `make_store()`)
must set only fields relevant to the test. Use `Default::default()`
or builder patterns for remaining fields. Fixtures must be defined
at the top of the `tests` module.

### REQ-T5: Async test runtime `[CONVENTION]`

Use `#[tokio::test]` for all async tests. Do not use
`#[tokio::test(flavor = "multi_thread")]` unless the test specifically
requires multi-threaded behavior. Single-threaded is the default and
sufficient for most tests.

### REQ-T6: No network calls in tests `[CONVENTION]`

Unit and integration tests must not make real network calls. Use
`wiremock` for HTTP API mocking and in-memory store backends for
persistence. Tests requiring a real RocksDB instance must use
`tempfile::TempDir` for isolation.

### REQ-T7: Prefer `mockall` for pure behavior mocks `[CONVENTION]`

When a test needs a mock that returns canned values or verifies call
expectations, use `mockall::mock!` to generate the mock. This
eliminates boilerplate trait implementations and standardizes mock
setup idioms across the workspace.

**Use `mockall`** for:
- Mocks that return pre-configured values (canned responses).
- Mocks that need call-count verification (`times()`).
- Mocks with conditional behavior per test (`.returning()` closures).

**Keep hand-written** for:
- **Stateful fakes** (in-memory stores that accumulate data across
  calls, e.g., `MemSnapshotStore`, `InMemoryConsentStore`).
- **Public test utilities** shared across crates (e.g.,
  `AcceptAllVerifier`, `RejectAllVerifier`).
- **Trivial marker structs** implementing `BatchInfo` or similar
  (~5 lines, not worth the macro overhead).

Pattern (matches existing usage in `bdp-core/src/account.rs`):

```rust
mockall::mock! {
    MyProvider {}

    impl SomeTrait for MyProvider {
        fn method(&self, arg: &str)
            -> impl Future<Output = Result<Value, DomainError>> + Send;
    }
}
```

---

## 15. Dependency Management

### REQ-DEP1: Cargo.lock must be committed `[CONVENTION]`

`Cargo.lock` must be committed to the repository. This ensures
reproducible builds and prevents supply-chain attacks via dependency
resolution drift.

### REQ-DEP2: Exact version pins for crypto crates `[CONVENTION]`

Cryptographic dependencies (`ark-*`, `ed25519-dalek`, `p384`, `sha2`,
`hmac`, `hkdf`, `sprs`) must use exact major version pins. Upgrades
to these crates require a review of the changelog for breaking changes
to serialization formats, API surface, or cryptographic correctness.

### REQ-DEP3: No wildcard or star dependencies `[CONVENTION]`

All workspace dependency versions must specify at least a major version
constraint. Wildcard (`*`) or empty version constraints are forbidden.

### REQ-DEP4: Feature propagation `[CONVENTION]`

Workspace crate features that depend on features in other workspace
crates must declare those dependencies explicitly:

```toml
[features]
serde = ["dep:serde", "bdp-integration/serde"]
```

Features must not silently enable or disable capabilities in transitive
dependencies.

### REQ-DEP5: Mutually exclusive features `[CONVENTION]`

Features that represent alternative implementations of the same
capability (e.g., `bls12_381` vs `bn254` curve backends) must be
documented as mutually exclusive. Enabling both simultaneously must
either be prevented at compile time or produce a clear compile error.

---

## 16. Configuration Management

### REQ-CFG1: HOCON configuration structure `[CONVENTION]`

All server binaries use HOCON format with a two-stage merge:
1. `resources/default.conf` — embedded defaults (part of the binary)
2. Runtime override via `--config` CLI flag

The loader merges: `default.conf` ← `override.conf`. Override values
take precedence. All fields must have sensible defaults in
`default.conf`.

### REQ-CFG2: Config example file `[CONVENTION]`

Every provider must maintain a `config.example.conf` file that
documents all available configuration fields with inline comments
explaining their purpose, valid values, and defaults. This file must
stay in sync with the config struct — when a field is added or removed
from the struct, both `default.conf` and `config.example.conf` must
be updated.

### REQ-CFG3: Store backend selection `[CONVENTION]`

Store backend selection (in-memory vs. RocksDB) is a runtime
configuration concern, resolved at the binary entry point. Core and
sync crates must never reference a concrete backend — they depend
only on store traits.

### REQ-CFG4: Namespace consistency across providers `[CONVENTION]`

All providers sharing the same store schema must use identical column
family names and TTL policies. Current standard namespaces:

| Namespace | TTL | Used by |
|-----------|-----|---------|
| `consent_records` | None (persistent) | All |
| `pending_index` | None (persistent) | All |
| `snapshots` | `retention_days` | Path A (Yapily, Fake) |
| `sync_state` | `retention_days` | All |

New namespaces must be documented here and in the provider guide.

---

## 17. Observability

> **Deferred** until metrics gathering infrastructure is implemented.
> Requirements below are documented for future enforcement.

### REQ-O1: Structured stage events `[NOT ENFORCED]`

Each pipeline stage should emit structured log events for:

- Stage entry/exit with `consent_id`, `account_id`, batch number.
- Change counts by type (`added`, `modified`, `removed`) per batch.
- Commitment root transitions (`prev_root` → `curr_root`).
- Attestation generation success/failure.
- Store latency (load/store durations).

Events are informational and must not affect pipeline behavior or
commitment computation.

---

## New Code Checklist

Before merging new code, verify:

- [ ] No new crate depends on an implementation or store-backend crate
      (REQ-D1, REQ-D3)
- [ ] Store access goes through domain store traits, not raw `KvStore`
      (REQ-D2)
- [ ] Pipeline stage ordering is preserved or RFC approved (REQ-P1)
- [ ] No `HashMap` serialization in crypto paths (REQ-DS2)
- [ ] No floating point in commitment or signing paths (REQ-DS3)
- [ ] Store writes only in `Finished` branch (REQ-F1)
- [ ] New `KvStore` backends pass contract tests (REQ-S3)
- [ ] Async traits use RPITIT, not `#[async_trait]` (REQ-I3)
- [ ] Error types use `thiserror` with structured variants (REQ-I4)
- [ ] `clippy --workspace` passes with no new warnings (all LINT rules)
- [ ] All channels are bounded — no `unbounded_channel()` (REQ-C2)
- [ ] No PII/PFI persisted to any store (REQ-DP1)
- [ ] No PII/PFI or credentials in log output (REQ-DP2)
- [ ] Config structs with secrets implement redacted `Debug` (REQ-DP5)
- [ ] New provider APIs use exponential backoff retry (REQ-C6)
- [ ] New column families with ephemeral data specify a TTL (REQ-RL2)
- [ ] Invalid config causes startup panic, not runtime error (REQ-RL3)
- [ ] No secret material in error `Display`/`Debug` output (REQ-SEC6)
- [ ] Proto field numbers not reused; removed fields use `reserved`
      (REQ-PB1)
- [ ] Store writes and consent ops are idempotent (REQ-ID1)
- [ ] New provider implements required traits and has config files
      (REQ-PR1, REQ-PR4)
- [ ] Provider API errors mapped to `DomainError`, not raw HTTP codes
      (REQ-PR5)
- [ ] Tests use `wiremock` for HTTP mocks, no real network calls
      (REQ-T6)
- [ ] Pure behavior mocks use `mockall::mock!`, not hand-written impls
      (REQ-T7)
- [ ] `Cargo.lock` committed after dependency changes (REQ-DEP1)
- [ ] `default.conf` and `config.example.conf` updated for config
      changes (REQ-CFG2)

---

## Enforcement Summary

| Status | Count | Requirements |
|--------|-------|-------------|
| `[COMPILER]` | 8 | REQ-D1, REQ-D3, REQ-P3, REQ-P4, REQ-I1, REQ-C1, REQ-PR1, REQ-PR2 |
| `[LINT-DENY]` | 3 | REQ-D4, REQ-D5, REQ-F4 |
| `[LINT-WARN]` | 1 | REQ-F4 (partial — `panic`/`unwrap`) |
| `[TEST]` | 4 | REQ-P2, REQ-P5, REQ-S3, REQ-DP6 |
| `[CONVENTION]` | 49 | REQ-D2, REQ-P1, REQ-DS1–DS3, REQ-F1–F3, REQ-S2, REQ-I2–I4, REQ-C2–C6, REQ-DP1–DP5, REQ-SEC1–SEC6, REQ-RL1–RL3, REQ-PB1–PB5, REQ-ID1–ID4, REQ-PR3–PR6, REQ-T1–T7, REQ-DEP1–DEP5, REQ-CFG1–CFG4 |
| `[NOT ENFORCED]` | 4 | REQ-S1, REQ-S1a, REQ-I5, REQ-O1 |
