---
description: Consent state machine, provider contract, cursor integrity, BDP configuration, store backends, resource limits
alwaysApply: true
---

# Idempotency, Providers & Configuration

Project-specific idempotency, provider, and configuration rules for
the BDP system. Generic principles in
`ai-rules/api-resilience-principles.md` (AR-3, AR-4).

---

## Idempotency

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
the same `(installation_id, institution_id)` pair before creating a new one.
If a pending consent exists, return `DomainError::PendingConsentExists`
rather than creating a duplicate.

---

## Provider Implementation Contract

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

The `Debug` impl must redact any credentials (see DH-6, RS-D10).

### REQ-PR3: Cursor integrity `[CONVENTION]`

Provider cursors must include an HMAC for tamper detection. The HMAC
key should be a versioned string (e.g., `"plaid-cursor-integrity-key-v1"`).
Cursors must also include a scope hash binding them to a specific
`(consent_id, account_id)` pair to prevent cross-scope replay.

### REQ-PR4: Configuration requirements `[CONVENTION]`

Every provider implementation must have:
- `resources/default.conf` — embedded defaults compiled into the binary
- `config.example.conf` — documented example for operators
- A config struct with `Deserialize` + validated at startup (AR-2)
- Callback/webhook URLs validated for HTTPS (DH-5) if applicable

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

## Concurrency Constraints

### REQ-C5: RwLock only for store backends `[CONVENTION]`

`tokio::sync::RwLock` is permitted only in store backend
implementations (e.g., `InMemoryBackend`) and short-lived caches
(e.g., JWK key cache). Pipeline stages and core logic must not hold
`RwLock` — all state flows through `BatchInfo` types.

---

## Resource Limits & Retention

### REQ-RL1: Bounded channel buffers `[CONVENTION]`

All inter-task channels use a fixed buffer size (`CHANNEL_BUFFER = 16`).
Changing this value affects memory usage and latency characteristics.
Changes require justification and documentation.

### REQ-RL2: TTL-based data retention `[CONVENTION]`

Snapshot and commitment tree state use RocksDB native per-column-family
TTL (default: 21 days, configurable via `commitment.retention_days`).
Expired entries are removed automatically during compaction.

Consent records have no TTL — they persist until explicit deletion
(`DeleteConsent`), or, when the optional retention janitor is enabled
(`consent.retention.enabled`, off by default; RFC-0014), until they can no
longer produce data (terminal states after `terminal_days`, never
authorized after `pending_hours`). Deleting a consent erases its
snapshots, tree states, sync head and pending-index entry with it.

New column families storing ephemeral data must specify a TTL.

---

## Configuration Management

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
stay in sync with the config struct.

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
| `provider_ref_index` | None (persistent) | All |
| `snapshots` | `retention_days` | Path A (Yapily, Fake) |
| `sync_state` | `retention_days` | All |
| `sync_heads` | None (persistent; erased with the consent) | All (RFC-0012) |
| `plaid_sync` | `retention_days` | Plaid (RFC-0020); declared by all |
| `instances` | None | All (RFC-0012 heartbeat) |
| `store_meta` | None (persistent) | All (RFC-0014 epoch ledger) |

New namespaces must be documented here and in the provider guide.

---

## Dependency Constraint

### REQ-DEP5: Mutually exclusive features `[CONVENTION]`

Features that represent alternative implementations of the same
capability (e.g., `bls12_381` vs `bn254` curve backends) must be
documented as mutually exclusive. Enabling both simultaneously must
either be prevented at compile time or produce a clear compile error.

---

## Enforcement Summary

| Status | Count | Rules |
|--------|-------|-------|
| `[COMPILER]` | 2 | REQ-PR1, REQ-PR2 |
| `[CONVENTION]` | 15 | REQ-ID2, REQ-ID3, REQ-ID4, REQ-PR3, REQ-PR4, REQ-PR5, REQ-PR6, REQ-C5, REQ-RL1, REQ-RL2, REQ-CFG1, REQ-CFG2, REQ-CFG3, REQ-CFG4, REQ-DEP5 |
