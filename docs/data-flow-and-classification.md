# Data Flow and Classification

This document describes what data the Bank Data Provider service handles,
how it flows through the system, what is persisted at rest, and how each
data element is classified for compliance purposes.

---

## 1. Data Classification

All data elements are classified into one of the following categories:

| Classification | Description | Examples |
|----------------|-------------|----------|
| **PII** (Personal Identifiable Information) | Data that can identify a natural person | *(none currently stored by the service)* |
| **PFI** (Personal Financial Information) | Data revealing financial activity or status | Transaction amounts, BIC codes, IBANs, account names |
| **Credentials** | Authentication tokens and secrets | Consent tokens, OAuth access tokens, API keys |
| **Metadata** | Operational data without personal or financial content | `consent_id`, status enums, timestamps, `institution_id` |
| **Opaque Hashes** | Non-reversible cryptographic digests | SHA-256 content hashes of transaction fields |
| **Cryptographic Material** | Keys, signatures, attestation reports | Ed25519 public keys, enclave signatures, TEE attestation reports |

---

## 2. Data at Rest

### 2.1 ConsentStore (via KvStore backends)

The consent store is the primary persistence layer, shared across all
provider implementations. It uses the `KvStore` abstraction with
backend-specific namespace isolation: RocksDB column families in production,
`InMemoryBackend` hash maps for testing.

#### Column Family: `consent_records`

Primary consent record storage. **Sealed at rest** (RFC-0010): every value
is an XChaCha20-Poly1305 envelope under a key the enclave derives from its
own secret, bound to the namespace and key, so the backend and its backups
hold ciphertext; the fields below are what the enclave sees after opening
a record.

| Field | Classification | Description |
|-------|---------------|-------------|
| **Key**: `consent_id` | Metadata | Internal UUID v4 identifying the consent |
| `consent_id` | Metadata | Same as key |
| `institution_id` | Metadata | Provider-native institution identifier |
| `installation_id` | Metadata | Installation identifier — opaque ID segregating consents per app installation |
| `status` | Metadata | `AwaitingAuthorization`, `Authorized`, `Revoked`, `Expired`, `Error` |
| `redirect_url` | Metadata | OAuth callback URL |
| `error_detail` | Metadata | Error description (if status is `Error`) |
| `provider_data` | Credentials + Metadata | Provider-specific struct (see below) |
| `features` | Metadata | `Vec<ConsentFeature>` — capability flags set at initialize time (e.g. `Extension`). Defaults to empty for legacy records. |
| `created_at` | Metadata | Record creation timestamp |
| `updated_at` | Metadata | Last modification timestamp |

**Provider data** is provider-specific and serialized as a tagged,
self-describing CBOR blob within the consent record (`provider_data`).
Typical contents:

| Provider | Field | Classification |
|----------|-------|---------------|
| Yapily | `yapily_user_uuid` | Metadata |
| Yapily | `consent_token` | Credentials |
| Yapily | `institution_id` | Metadata |
| Yapily | `reconfirm_by` | Metadata |
| Yapily | `last_confirmed_at` | Metadata |
| Plaid | `access_token` | Credentials |
| Plaid | `link_token` | Credentials (cleared after exchange) |
| Plaid | `item_id` | Metadata |
| Plaid | `client_user_id` | Metadata |
| Plaid | `institution_id` | Metadata |
| Plaid | `available_account_ids` | Metadata |
| Plaid | `bic` | Metadata |
| Plaid | `consent_id` | Metadata (embedded in per-consent callback URL) |
| Fake | `consent_token` | Credentials |
| Fake | `institution_id` | Metadata |

**Serialization**: the record is protobuf (prost). Its `provider_data` field
is `magic "PDAT" ‖ format version 1 ‖ CBOR body`: self-describing, so a
provider can add a field or drop an optional one without a format version
bump, while a blob of another record kind or of an unknown version is
rejected rather than misread (AR-5).

#### Column Family: `pending_index`

Secondary index for duplicate consent prevention. Values are sealed like
`consent_records`; the composite key is plaintext.

| Field | Classification | Description |
|-------|---------------|-------------|
| **Key**: `{installation_id}:{institution_id}` | Metadata | Composite lookup key |
| **Value**: `consent_id` | Metadata | Reference to consent record |

This index is maintained alongside `consent_records` via two `KvStore`
namespace writes. Stale entries are cleaned up lazily during reads.

#### Column Family: `snapshots` (Path A providers only)

Cursor-keyed content hashes for delta sync change detection.
Not present in Path B providers (e.g. Plaid), which receive
pre-computed changes from the provider and do not require snapshot
diffing.

| Field | Classification | Description |
|-------|---------------|-------------|
| **Key**: `{consent_id}:{account_id}:{cursor}` | Metadata | Composite scope key |
| **Value**: `HashMap<String, [u8; 32]>` | Opaque Hashes | Map of transaction ID to SHA-256 content hash |

**Privacy guarantee**: Snapshots contain **only non-reversible SHA-256
content hashes**. No PII, PFI, or raw transaction data is stored. The
hash cannot be reversed to recover the original transaction fields.

Content hash input covers: `id`, `bic`, `name`, `status`, `amount`
(currency, base, atto), `initiation_date`, `settlement_date`,
`is_consumption`. The `is_mutable` field is explicitly excluded.

#### Column Family: `sync_state`

Cursor-keyed Verkle tree state for commitment proofs (RFC-0003).

| Field | Classification | Description |
|-------|---------------|-------------|
| **Key**: `{consent_id}:{account_id}:{cursor}` | Metadata | Composite scope key |
| **Value**: serialized `VerkleTreeState` | Opaque Hashes | Verkle tree nodes with KZG commitments over BLS12-381. Contains only SHA-256 content hashes as leaf values -- no PII or PFI. |

**Privacy guarantee**: The tree state contains only **opaque KZG
commitments** (48-byte compressed BLS12-381 G1 points) and **SHA-256
content hashes** as leaf values. No PII, PFI, or raw transaction data
is stored. The tree structure is a cryptographic commitment to the set
of transaction content hashes.

**Serialization**: bincode.

#### Column Family: `plaid_sync` (Plaid only, RFC-0020)

Cursor-keyed account sync state: the durable Plaid cursor of the account's
stream and the changes it reported that the submitter has not received yet,
mostly the part of a day that settled after the window end.

| Field | Classification | Description |
|-------|---------------|-------------|
| **Key**: `{consent_id}:{account_id}:{cursor}` | Metadata | Composite scope key |
| **Value**: `AccountSyncState` | PFI (sealed) | Plaid cursor, window end, predecessor cursor, and held changes: per transaction its id, status, amount, settlement and initiation dates, `is_spending` and name (Plaid's description, which often names the merchant) |

**Classification exception**: Transaction data is persisted only in
`plaid_sync`: the canonical and descriptive fields of the transactions an
account's stream reported and the submitter has not yet received, sealed
under the epoch envelope, bounded by retention and erased with the consent.
Raw provider payloads are never persisted, nor the bank identifier or
Plaid's merchant, location, counterparty, category and payment-metadata
fields. For
this namespace, confidentiality at rest is a cryptographic property: an
operator with database access reads ciphertext, and the keys exist only
inside the enclave.

**Serialization**: bincode with a version tag, inside the envelope.

### 2.2 MockBankDataStore (Development Only)

A separate RocksDB instance used exclusively by the mock provider for
generated test data. **Not present in production deployments.**

| Column Family | Key | Value | Classification |
|---------------|-----|-------|---------------|
| `fake_accounts` | `{consent_token}` | JSON `Vec<SerializableAccount>` | PFI (generated) |
| `fake_transactions` | `{consent_token}:{account_id}` | JSON `Vec<SerializableTransaction>` | PFI (generated) |

All data is synthetically generated and deterministic (seeded from
`SHA-256(consent_token)`).

---

## 3. Data in Transit (Never Persisted)

The following data flows through the system in memory during gRPC request
handling but is **never written to disk**, except the held Plaid changes in
`plaid_sync` (§2.1).

### 3.1 Account Objects

Fetched on-demand from the bank aggregator API and streamed to the gRPC
client. No caching or persistence.

| Field | Classification |
|-------|---------------|
| `id` | PFI |
| `name` | PFI |
| `official_name` | PFI |
| `mask` (last 2-4 digits) | PFI |
| `urn` (IBAN or similar) | PFI |

### 3.2 Transaction Objects

Loaded in paginated batches from the bank aggregator API. Streamed to the
gRPC client via a bounded channel (buffer size 16) with backpressure.
Content hashes are computed in memory for delta sync, but the full
transaction data is never persisted outside `plaid_sync`.

| Field | Classification |
|-------|---------------|
| `id` | PFI |
| `bic` | PFI |
| `amount` (currency, base, atto) | PFI |
| `initiation_date` | PFI |
| `settlement_date` | PFI |
| `name` (merchant/payee) | PFI |
| `status` (Pending, Posted, Cancelled) | Metadata |
| `is_consumption` | Metadata |
| `is_mutable` | Metadata |

A raw read (`ListRawTransactions`, RFC-0021) is a second flow of the same
objects in transit: the transactions of a caller-named date range, each
with its `direction` (inflow or outflow; Metadata), streamed through its own
bounded channel. It persists nothing, reads and writes none of the stores
in section 2, and sends nothing to the exchange-rate or deduplication
services. The response is not signed. It exposes more per call than a sync
does (a range, where a sync exposes a day) to the same caller.

Two derived values travel beside each change and are classified with the
amount they derive from (RFC-0017): `settlement_amount` (the amount in the
request's settlement currency) and `exchange_rate` (the rate it was
converted at, and the instant). Both are computed in the pipeline and
never persisted. What leaves the enclave to obtain them is the currency
pair and the record's settlement instant, to the second — never the
amount, the identifier or the account. A page's distinct (currency,
instant) queries that the sync's cache cannot answer go out together: in
batch calls of at most 256 queries, so up to ⌈n/256⌉ calls for n queries,
or one call per (currency, instant) against a service without the batch
method. The exchange-rate service so learns which pairs a deployment
converts at which instants, and which of those instants came from one
page of one account's records, but not whose account it is.

Each quoted rate is held against the central banks' published rates
(RFC-0018). What leaves the enclave for that is a request to a bank's
public data endpoint for **a range of value dates** — no currency pair the
deployment converts, no instant, no amount, no identifier — because the
cache fetches every pair a bank publishes for the whole window on a
schedule, never on demand for a record. What comes back is public data. The
banks' certificate chains are kept (see `reference_certs` below) and the
routes and rows a sync's checks used travel with its commitment as
evidence; neither says anything about a record beyond the pairs and days
the sync converted.

A third derived value travels beside a claimed change: its deduplication
`fingerprint` (RFC-0020), computed in the enclave from the record's bank
identifier, amount, direction and settlement instant, and never persisted.
What leaves the enclave to obtain it is, per key epoch of a page, one
**blinded** curve point per record — uniform in the group whatever the
record is — and then, to record the claim, the batch context, the epoch and
each record's provider-issued `id` with its fingerprint. No field of the
transaction is sent: not the identifier, the amount or the instant, and not
the canonical preimage they are encoded into. The fingerprint service so
learns how many records of which key epoch a page of a batch holds, their
ids and their fingerprints. The blinding scalar and the unblinded point
exist in memory for one evaluation and are neither logged nor stored. Both
requests are signed by the enclave key and name the attester and the L2
chain id.

### 3.3 Transaction Changes

Transaction changes are produced in one of two ways depending on the
provider (RFC-0002):

- **Path A (date-range providers — Yapily, Fake):** Computed by
  `TransactionSyncAdapter` by comparing current transaction batches
  against stored content-hash snapshots.
- **Path B (native sync providers — Plaid):** Produced by
  `PlaidDateRangeFilter`, which drains each account's own
  `/transactions/sync` stream into the account's state in `plaid_sync`
  and releases what settled up to `end_timestamp`; what settled later stays
  held there until a later window covers it (RFC-0020). No
  `TransactionSyncAdapter` or `SnapshotStore` is involved.

In both cases each change is enriched with commitment proofs (RFC-0003)
and an Ed25519 enclave signature (RFC-0004) before being streamed to
the gRPC client.

| Change Type | Data |
|-------------|------|
| `Added` | Full `Transaction` object (PFI) + commitment proofs + signature |
| `Modified` | Full `Transaction` object with current values (PFI) + commitment proofs + signature |
| `Removed` | Transaction `id` (PFI) + pre-computed `id_hash` (Opaque Hash) + commitment proofs + signature |

The `Removed` variant carries both `id: String` (the provider-issued transaction
ID) and `id_hash: [u8; 32]` (pre-computed `SHA-256(id)`). The `id_hash` is the
commitment tree key and matches the key used when the transaction was first
committed as `Added`. It is computed once at the integration boundary and passed
through the pipeline without recomputation.

**Commitment guard**: Before processing a `Modified` or `Removed` change, the
commitment layer checks whether the key exists in the tree via `tree.prove()`.
If the key was never committed (e.g. the transaction was filtered by date range
before reaching the commitment stage), the change is skipped with a `warn!` log.
This prevents phantom tree entries for transactions that were never committed.

### 3.4 Enclave Signatures and Attestation (RFC-0004)

Each transaction change carries an Ed25519 signature produced by the
enclave. At the end of each sync session, a TEE attestation report
is produced binding the commitment root and enclave public key to the
measured binary. This data is streamed to the gRPC client as part of
the `SyncCommitment` message.

| Field | Classification | Description |
|-------|---------------|-------------|
| `signature` (per change) | Cryptographic Material | 64-byte Ed25519 signature over canonical signing payload |
| `attestation.platform` | Metadata | TEE platform (Nitro, TDX, Local, etc.) |
| `attestation.enclave_type` | Metadata | Software implementation ID and version |
| `attestation.report` | Cryptographic Material | Raw platform-specific attestation document |
| `attestation.measurement` | Cryptographic Material | SHA-256 hash of the enclave binary |
| `attestation.report_data` | Cryptographic Material | `[SHA-256(commitment_root) \| Ed25519 public key]` |
| `enclave_public_key` | Cryptographic Material | 32-byte Ed25519 verifying key |
| `sync_timestamp` | Metadata | Timestamp when the sync session completed |

**Privacy note**: Attestation data does not contain any PII or PFI.
The attestation report binds cryptographic commitments (hashes and
public keys) to a measured binary -- no financial data appears in the
attestation.

### 3.5 Authentication Tokens

Consent tokens / access tokens are resolved from the consent store
per-request by `ConsentService::get_auth_token()`. They are passed
in-memory to the provider integration for API calls and are **never
cached** beyond the request lifetime.

| Field | Classification |
|-------|---------------|
| Consent access token | Credentials |

---

## 4. Data Flow Diagrams

### 4.1 Consent Initialization

```mermaid
sequenceDiagram
    participant Client
    participant gRPC as gRPC Service
    participant CS as ConsentService
    participant CI as ConsentIntegration
    participant Store as ConsentStore

    Client->>gRPC: InitializeConsent(institution_id, installation_id)
    gRPC->>CS: initialize_consent()
    CS->>Store: check pending_index (Metadata)
    Store-->>CS: no duplicate
    CS->>CI: initialize() — call provider API
    CI-->>CS: ConsentInitResult{features, ...} + ProviderData (Credentials)
    CS->>Store: save to consent_records CF (Metadata + Credentials + features)
    CS->>Store: save to pending_index CF (Metadata)
    CS-->>gRPC: ConsentInfo{features, ...}
    gRPC-->>Client: authorization_url
```

**Data persisted**: `ConsentRecord<D>` with Metadata
(`installation_id`, `institution_id`, status, timestamps, `features`) and
Credentials (in `provider_data`). The `features` field captures
capability flags determined at initialization time (e.g.
`ConsentFeature::Extension` for Yapily UK OBIE consents).

### 4.2 Transaction Sync (Initial Load)

```mermaid
sequenceDiagram
    participant Client
    participant gRPC as gRPC Service
    participant TSO as TransactionSyncOrchestrator
    participant CS as ConsentService
    participant TSP as TransactionSyncProver
    participant TSC as TransactionSyncCommitment
    participant TSA as TransactionSyncAdapter
    participant TI as TransactionIntegration
    participant SS as SnapshotStore
    participant CMS as CommitmentStore

    Client->>gRPC: LoadTransactions(consent_id, start_date)
    gRPC->>TSO: load_transactions()
    TSO->>CS: get_auth_token() — resolve Credentials
    CS-->>TSO: consent_token

    loop Paginated batch loading
        TSO->>TSP: load_changes()
        TSP->>TSC: load_changes()
        Note over TSC,CMS: First call: create fresh tree (no prior state)
        TSC->>TSA: load_changes()
        TSA->>TI: load_batch() — fetch PFI from bank API
        TI-->>TSA: Vec of Transaction (PFI, in memory)
        TSA->>TSA: content_hash() for mutable transactions
        TSA->>SS: store snapshot (Opaque Hashes only)
        TSA-->>TSC: Vec of TransactionChange
        TSC->>TSC: tree.insert() + generate proofs
        TSC-->>TSP: Vec of CommitmentChange (with proofs)
        TSP->>TSP: sign each change (Ed25519)
        TSP-->>TSO: Vec of SignedChange
        TSO-->>gRPC: stream SignedChange (Added + proof + signature)
        gRPC-->>Client: TransactionChange (PFI + proof + signature)
    end

    TSC->>CMS: store tree state keyed by outgoing cursor
    TSP->>TSP: generate attestation (report_data = SHA-256(root) + pubkey)
    gRPC-->>Client: SyncCommitment (attestation, enclave_public_key, sync_timestamp)
```

**Data persisted**: SHA-256 content hashes in the `snapshots` column
family, Verkle tree state in the `sync_state` column family. Full
transaction data exists only in memory during streaming. Attestation
and signatures are computed in-flight and not persisted.

### 4.3 Transaction Sync (Delta / Cursor-based)

```mermaid
sequenceDiagram
    participant Client
    participant gRPC as gRPC Service
    participant TSO as TransactionSyncOrchestrator
    participant TSP as TransactionSyncProver
    participant TSC as TransactionSyncCommitment
    participant TSA as TransactionSyncAdapter
    participant TI as TransactionIntegration
    participant SS as SnapshotStore
    participant CMS as CommitmentStore

    Client->>gRPC: LoadTransactions(consent_id, cursor)
    gRPC->>TSO: load_transactions()
    TSO->>TSP: load_changes(cursor)
    TSP->>TSC: load_changes(cursor)
    TSC->>CMS: load tree state by incoming cursor
    CMS-->>TSC: VerkleTreeState (reconstruct tree)
    TSC->>TSA: load_changes(cursor)
    TSA->>SS: load previous snapshot (Opaque Hashes)
    SS-->>TSA: HashMap of tx_id to SHA-256

    loop Paginated batch loading
        TSA->>TI: load_batch() — fetch current PFI from bank API
        TI-->>TSA: Vec of Transaction (PFI, in memory)
        TSA->>TSA: diff_page() — compare current hashes vs previous
        TSA-->>TSC: Vec of TransactionChange (Added/Modified)
        TSC->>TSC: tree.insert/remove() + generate proofs
        TSC-->>TSP: Vec of CommitmentChange (with proofs)
        TSP->>TSP: sign each change (Ed25519)
        TSP-->>TSO: Vec of SignedChange
        TSO-->>gRPC: stream changes (PFI + proof + signature)
        gRPC-->>Client: TransactionChange (PFI + proof + signature)
    end

    TSA->>TSA: diff_removed() — detect removals from previous snapshot
    TSA->>SS: store new snapshot (Opaque Hashes)
    TSC->>CMS: store tree state keyed by outgoing cursor
    TSP->>TSP: generate attestation
    gRPC-->>Client: SyncCommitment (attestation, enclave_public_key, new cursor)
```

### 4.4 Raw Transaction Read (RFC-0021)

```mermaid
sequenceDiagram
    participant Client
    participant gRPC as gRPC Service
    participant RawOrch as RawTransactionOrchestrator
    participant RI as RawTransactionIntegration

    Client->>gRPC: ListRawTransactions(consent_id, account_id, start, end)
    gRPC->>RawOrch: load_raw_transactions()
    RawOrch->>RawOrch: resolve token and bank identifier (ConsentStore, read only)

    loop Provider pages
        RawOrch->>RI: load_raw() — fetch the range's PFI from bank API
        RI-->>RawOrch: Vec of RawRecord (PFI + direction, in memory)
        RawOrch->>RawOrch: keep [start, end), drop repeated ids
        RawOrch-->>gRPC: stream records
        gRPC-->>Client: RawTransaction (PFI + direction, unsigned)
    end
```

No store is written, and no stage of the sync pipeline runs: there is no
snapshot, no commitment, no conversion, no claim and no signature.

---

## 5. Security Properties

### 5.1 Snapshot Store Privacy

The snapshot store is specifically designed to avoid storing sensitive data:

- **Content hashes are non-reversible**: SHA-256 is a one-way function.
  Given only the hash, it is computationally infeasible to recover the
  original transaction fields.
- **No PII or PFI at rest in snapshots**: The snapshot column family
  contains only `HashMap<String, [u8; 32]>` -- transaction IDs mapped to
  32-byte hashes.
- **Transaction IDs in snapshot keys**: Transaction IDs are provider-specific
  identifiers that do not constitute PII on their own.

### 5.2 Commitment Store Privacy

The commitment store (`sync_state` column family) mirrors the privacy
properties of the snapshot store:

- **Leaf values are content hashes**: The Verkle tree stores only
  `SHA-256(transaction_fields)` as leaf values -- no raw PII or PFI.
- **Internal nodes are KZG commitments**: 48-byte compressed BLS12-381
  G1 points that authenticate children without revealing their content.
- **Tree state is purely cryptographic**: Even with full access to the
  serialized tree, an attacker cannot recover transaction data.

### 5.3 Attestation Data Privacy

Attestation reports and enclave signatures do not contain PII or PFI:

- The `report_data` field is the identity binding
  `SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)` (RFC-0008): the enclave
  key and the digest of the runtime manifest, which names the data source
  but no user or account. Neither reveals financial data.
- The `measurement` field is the SHA-256 hash of the enclave binary --
  the same for all users.
- Per-change signatures cover `id_hash`, `content_hash`, and proof
  bytes -- all opaque cryptographic data.

### 5.4 Credential Handling

- API keys and secrets are loaded from HOCON configuration files at
  startup and held in memory. They are never persisted by the service
  itself.
- Consent tokens (OAuth access tokens) are stored within `provider_data`
  in the consent store, **sealed** per record with XChaCha20-Poly1305 under
  a key the enclave derives from its own secret (RFC-0010): the database,
  its backups and anyone with SQL access see ciphertext. They are only
  retrieved via `ConsentService::get_auth_token()` and passed directly to
  provider integration methods. The key exists only where the enclave key
  exists; losing the deployment's enclave identity makes the records
  unreadable and users re-consent. The key rotates by epoch with the
  records re-wrapped in place, and a retired epoch's records are
  unreadable on every instance (RFC-0014).
- When `consent.retention` is enabled (it is off by default), consents
  that can no longer produce data (revoked, expired, errored, or never
  authorized) are deleted after a retention horizon. Deleting a consent
  erases its snapshots, tree states, sync head and held Plaid changes
  with it (RFC-0014, RFC-0020), so credential-bearing records do not
  outlive their use.
- No credential caching layer exists beyond the consent store.

### 5.5 State continuity and envelope records (RFC-0012, RFC-0014)

Four namespaces hold operational state with no PII or PFI:

- `store_meta`: the envelope epoch ledger (current and retired key epochs,
  re-wrap progress, the key id of every epoch ever open). Metadata.

- `sync_heads`: per `(consent_id, account_id)`, the number of commitments
  emitted, the last cursor and commitment root, and the lease of a
  running sync. Metadata plus opaque cryptographic material. The key is
  plaintext, so anyone with SQL access can link accounts to consents
  through it (the consent records themselves are sealed).
- `instances`: one record per running instance, a random instance id and
  a beat counter, used to detect clones and rolled-back stores.
- `reference_certs` (RFC-0018): the certificate chain each central bank
  presented on the connections its rates were fetched over, keyed by the
  SHA-256 of the end-entity certificate, stored plaintext and served at
  `GET /tee/reference-certs/{leaf}`. Public documents — nothing an
  observer of the bank's TLS could not see.

### 5.6 Transport Security

- All client-facing APIs use gRPC (HTTP/2). TLS configuration is handled
  at the infrastructure level.
- Provider API calls use HTTPS via `reqwest`. With
  `<provider>.upstream_ca_file` set, the client trusts only that CA bundle
  for the upstream and the runtime manifest discloses the bundle's
  digests as `upstream_pins`, so a verifier can check which CAs the
  deployment reaches the provider through (RFC-0016).
- The fingerprint service is reached over gRPC, with TLS when
  `fingerprint.tls_enabled` is set. The requests hold no transaction field
  either way (RFC-0020, section 3.2): a plaintext link exposes blinded
  points, record ids and fingerprints.
- No PII or PFI is included in URL query parameters or path segments.

---

## 6. Summary Table

| Data Element | Classification | At Rest | In Transit | Store Location |
|-------------|---------------|---------|-----------|----------------|
| `installation_id` | Metadata | Yes | Yes (gRPC) | `consent_records` |
| `consent_id` | Metadata | Yes | Yes (gRPC) | `consent_records`, `pending_index`, `snapshots` key (Path A only) |
| `institution_id` | Metadata | Yes | Yes (gRPC) | `consent_records`, `pending_index` key |
| Consent status | Metadata | Yes | Yes (gRPC) | `consent_records` |
| `features` (capability flags) | Metadata | Yes | Yes (gRPC) | `consent_records` |
| Provider tokens | Credentials | Yes (sealed, RFC-0010) | In memory | `consent_records` (`provider_data`) |
| API keys | Credentials | No* | In memory | Configuration files only |
| Transaction data | PFI | Held Plaid changes only (sealed, RFC-0020) | Yes (gRPC stream) | Memory; `plaid_sync` until delivered |
| Account data | PFI | No | Yes (gRPC) | Memory only |
| Content hashes | Opaque Hashes | Yes (Path A only) | No | `snapshots` (Path A only) |
| Verkle tree state | Opaque Hashes | Yes | No | `sync_state` |
| Sync head (sequence, cursor, root, lease) | Metadata / Cryptographic Material | Yes | `sequence` on the gRPC stream | `sync_heads` |
| Instance heartbeat | Metadata | Yes | No | `instances` |
| Envelope epoch ledger | Metadata | Yes | No | `store_meta` |
| Central-bank certificate chains | Metadata (public documents) | Yes | Yes (`/tee/reference-certs/{leaf}`) | `reference_certs` |
| Transaction changes | PFI | No | Yes (gRPC stream) | Memory only |
| Raw transactions and their direction (RFC-0021) | PFI | No | Yes (gRPC stream, unsigned) | Memory only |
| Deduplication fingerprint | Opaque Hashes | No | Yes (gRPC stream; to the fingerprint service with the record's `id`) | Memory only |
| Blinded points | Cryptographic Material | No | Yes (to the fingerprint service) | Memory only |
| Ed25519 signatures | Cryptographic Material | No | Yes (gRPC stream) | Memory only |
| Attestation report | Cryptographic Material | No | Yes (gRPC stream) | Memory only |
| Enclave public key | Cryptographic Material | No | Yes (gRPC stream) | Memory only |

\* API keys are stored in configuration files managed by the deployment
infrastructure, not by the service itself.
