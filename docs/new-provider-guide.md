# Building a New Bank Data Provider Integration

Step-by-step guide for adding a new bank aggregator (e.g. TrueLayer, Tink,
Salt Edge) to the Bank Data Provider service.

Throughout the guide, replace `acme` with your provider name.

> **Reference implementations:**
>
> - **Path A (date-range):** `bdp-mock` and `bdp-yapily` — fully working
>   providers using `TransactionIntegration` + `TransactionSyncAdapter` with
>   snapshot-based delta sync. Use as a template for providers that return
>   raw transaction lists.
>
> - **Path B (native sync):** `bdp-plaid` — fully working provider using
>   `TransactionSyncIntegration` directly. Plaid's `/transactions/sync`
>   endpoint returns pre-computed Added/Modified/Removed changes, so no
>   `TransactionSyncAdapter` or `SnapshotStore` is needed. Use as a
>   template for providers with a native sync endpoint.

---

## Prerequisites

- Working Rust toolchain (edition 2021+)
- Familiarity with the three-layer architecture described in the
  [core crate README](../crates/bank-data-provider-core/README.md)
- API documentation for the target bank aggregator

---

## Step 1 -- Scaffold the crate

Create a new implementation crate under `implementations/`:

```
implementations/bank-data-provider-acme/
  Cargo.toml
  resources/
    default.conf
  src/
    lib.rs
    client.rs
    config.rs
    bin/
      acme-server.rs
```

**Cargo.toml:**

```toml
[package]
name = "bdp-acme"
version = "0.1.0"
edition = "2021"

[dependencies]
bdp-core.workspace = true
bdp-grpc = { version = "0.1", path = "../../crates/bdp-grpc" }

# Store abstraction
bdp-kv-store.workspace = true
bdp-kv-store-inmemory.workspace = true
bdp-kv-store-sql.workspace = true
bdp-store.workspace = true

# Sync pipeline (commitment + fingerprinting + conversion + attestation)
bdp-fingerprint.workspace = true
bdp-sync-fingerprint.workspace = true
bdp-exchange-rate.workspace = true
bdp-sync-exchange-rate.workspace = true
bdp-sync-prover.workspace = true
bdp-tee-boot.workspace = true

tokio.workspace = true
anyhow.workspace = true
chrono.workspace = true

hocon = { version = "0.9", features = ["serde-support"] }
clap.workspace = true
tracing.workspace = true
tracing-subscriber.workspace = true

# Add your provider's HTTP client / SDK dependencies here

[dev-dependencies]
tokio = { workspace = true, features = ["macros", "rt-multi-thread"] }
```

Add the crate to the workspace `Cargo.toml` members list.

---

## Step 2 -- Build the API client

Create `src/client.rs` with a typed wrapper around the provider's REST API.
This layer handles HTTP calls, authentication headers, request/response
serialization, and retries. It should expose methods that return
provider-native types (not domain types).

```rust
pub struct AcmeClient {
    http: reqwest::Client,
    api_key: String,
}

impl AcmeClient {
    pub fn new(api_key: &str) -> Self { ... }

    pub async fn create_consent(
        &self,
        institution_id: &str,
        redirect_url: &str,
    ) -> anyhow::Result<AcmeConsentResponse> { ... }

    pub async fn list_accounts(
        &self,
        access_token: &str,
    ) -> anyhow::Result<Vec<AcmeAccount>> { ... }

    pub async fn list_transactions(
        &self,
        access_token: &str,
        account_id: &str,
        from: DateTime<Utc>,
        offset: u32,
        limit: u32,
    ) -> anyhow::Result<AcmeTransactionPage> { ... }
}
```

Keep this layer thin -- no business logic, no domain types.

---

## Step 3 -- Define provider-specific data types

### 3a. ProviderData

Define the data that gets stored alongside each consent record. This is
the associated type `ConsentIntegration::ProviderData`.

```rust
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AcmeProviderData {
    /// Provider's internal user identifier.
    pub provider_user_id: String,
    /// Provider's consent/authorization ID.
    pub provider_consent_id: Option<String>,
    /// Institution identifier in the provider's system.
    pub institution_id: String,
    /// Access token obtained after user authorization.
    pub access_token: Option<String>,
}
```

Requirements: `Send + Sync + Clone + Serialize + Deserialize` (serialization
is needed for RocksDB persistence).

### 3b. BatchInfo

Define the pagination state for transaction loading. This is the
associated type `TransactionIntegration::BatchInfo`.

```rust
use bank_data_provider_core::transaction::After;
use bank_data_provider_core::error::DomainError;
use bank_data_provider_core::BatchInfo;

#[derive(Debug, Clone)]
pub struct AcmeBatchInfo {
    pub start_date: DateTime<Utc>,
    pub offset: u32,
    pub cursor_token: Option<String>,
}

impl BatchInfo for AcmeBatchInfo {
    fn try_from_after(after: After) -> Result<Self, DomainError> {
        match after {
            After::StartDate(date) => Ok(Self {
                start_date: date,
                offset: 0,
                cursor_token: None,
            }),
            After::Cursor(cursor) => {
                // Parse your cursor format back into pagination state
                Self::decode(&cursor).map_err(|e| DomainError::InvalidCursor {
                    message: e.to_string(),
                })
            }
        }
    }
}
```

The `try_from_after` method is called at the start of each
`TransactionSyncService::load_transactions` invocation to initialize the
pagination loop.

---

## Step 4 -- Implement ConsentIntegration

This trait handles the consent lifecycle via provider API calls.
No storage logic belongs here -- the orchestration layer manages persistence.

```rust
use std::sync::Arc;
use bank_data_provider_core::consent::*;
use bank_data_provider_core::ConsentIntegration;

pub struct AcmeIntegration {
    client: Arc<AcmeClient>,
}

impl ConsentIntegration for AcmeIntegration {
    type ProviderData = AcmeProviderData;

    async fn initialize(
        &self,
        institution_id: &str,
        country_code: &str,
        installation_id: &str,
        redirect_url: &str,
        _locale: &str,
    ) -> Result<(ConsentInitResult, AcmeProviderData), DomainError> {
        // The caller supplies the provider-native institution identifier and
        // its ISO 3166-1 alpha-2 country code. Trust them — do not validate
        // against provider configuration.

        // 1. Call provider API to create consent/authorization
        let response = self.client
            .create_consent(institution_id, redirect_url)
            .await
            .map_err(|e| DomainError::Internal { message: e.to_string() })?;

        // 2. Build the domain result and provider data.
        // Set features based on provider-specific logic.
        // For example, if the institution supports consent extension:
        //   features.push(ConsentFeature::Extension);
        let features = vec![];

        let init_result = ConsentInitResult {
            consent_id: response.consent_id.clone(),
            authorization_url: response.auth_url,
            authorization_url_expires_at: None,
            features,
        };

        let provider_data = AcmeProviderData {
            provider_user_id: installation_id.to_string(),
            provider_consent_id: Some(response.consent_id),
            institution_id: institution_id.to_string(),
            access_token: None,
        };

        Ok((init_result, provider_data))
    }

    async fn refresh_consent_status(
        &self,
        provider_data: &AcmeProviderData,
    ) -> Result<ConsentRefreshResult<AcmeProviderData>, DomainError> {
        // Query provider for current consent status and return the
        // reconciled result (status + updated provider data).
        // Called by the orchestration layer when `force_refresh` is
        // requested on GetConsent.
        todo!("Implement refresh from provider API")
    }

    async fn revoke(
        &self,
        provider_data: &AcmeProviderData,
    ) -> Result<(), DomainError> {
        // Call provider API to revoke the consent
        self.client
            .revoke_consent(provider_data.provider_consent_id.as_deref().unwrap())
            .await
            .map_err(|e| DomainError::Internal { message: e.to_string() })
    }

    async fn recover(
        &self,
        provider_data: &AcmeProviderData,
        _locale: &str,
    ) -> Result<ConsentRecoverResult, DomainError> {
        // Call provider API to re-authorize an expired consent
        todo!("Implement reauthorization flow")
    }

    fn consent_access_token(
        &self,
        provider_data: &AcmeProviderData,
    ) -> Option<String> {
        provider_data.access_token.clone()
    }
}
```

**Key points:**

- `initialize` is called by `ConsentService` after it checks for duplicate
  pending consents. You do not need to check for duplicates.
- `initialize` must populate `ConsentInitResult::features` with the
  capabilities this consent supports. Return an empty `vec![]` if the
  provider has no optional features. The orchestrator persists features
  in `ConsentRecord` so clients can discover them via `GetConsent`.
- `refresh_consent_status` is called when the client requests
  `force_refresh` on `GetConsent`. Return the reconciled status and any
  updated provider data (e.g. a refreshed consent token).
- `consent_access_token` extracts the auth credential from your provider
  data. This is called by the orchestration layer to resolve auth before
  account/transaction operations.
- `extend_consent` has a default implementation that returns
  `DomainError::NotSupported`. Override it only if the provider supports
  a lightweight consent extension API (e.g. Yapily UK OBIE). The
  orchestrator guards this call behind a `ConsentFeature::Extension`
  feature flag check and a PSD2 SCA recency check -- providers do not
  need to duplicate those validations.
- All trait methods return `DomainError` -- use the variant that best
  matches the semantics (e.g. `ProviderError` for upstream API failures).

---

## Step 5 -- Implement AccountIntegration

```rust
use bank_data_provider_core::account::Account;
use bank_data_provider_core::error::DomainError;
use bank_data_provider_core::AccountIntegration;

impl AccountIntegration for AcmeIntegration {
    async fn list_accounts(
        &self,
        consent_token: &str,
    ) -> Result<Vec<Account>, DomainError> {
        let acme_accounts = self.client
            .list_accounts(consent_token)
            .await
            .map_err(|e| DomainError::ProviderError { message: e.to_string() })?;

        Ok(acme_accounts.into_iter().map(|a| Account {
            id: a.account_id,
            name: a.display_name,
            official_name: a.official_name,
            mask: a.account_number_last4,
            urn: a.iban,
        }).collect())
    }
}
```

The `consent_token` is already resolved by `AccountService`. You just
pass it to your provider client.

---

## Step 6 -- Implement transaction loading

There are **two paths** depending on whether the bank aggregator provides
its own sync/delta API:

| Provider capability | Trait to implement | Delta sync handled by |
|--------------------|--------------------|----------------------|
| Returns raw transaction lists (most providers) | `TransactionIntegration` | `TransactionSyncAdapter` (wraps your impl with snapshot-based diff) |
| Returns pre-computed changes natively (e.g. Plaid Sync) | `TransactionSyncIntegration` | The provider itself |

Choose **one** of the two paths below.

### Path A: TransactionIntegration (raw batches)

Use this path when the provider API returns paginated lists of
transactions and does **not** have a native sync/delta endpoint. The
framework will wrap your implementation with `TransactionSyncAdapter` to
compute Added/Modified/Removed changes automatically via content-hash
snapshots.

```rust
use bank_data_provider_core::transaction::*;
use bank_data_provider_core::*;

impl TransactionIntegration for AcmeIntegration {
    type BatchInfo = AcmeBatchInfo;

    async fn load_batch(
        &self,
        _consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<AcmeBatchInfo>,
    ) -> Result<DataBatch<AcmeBatchInfo>, DomainError> {
        let batch_info = options.batch_info;

        // 1. Call provider API
        let page = self.client
            .list_transactions(
                consent_token,
                account_id,
                batch_info.start_date,
                batch_info.offset,
                PAGE_LIMIT,
            )
            .await
            .map_err(|e| DomainError::ProviderError {
                message: e.to_string(),
            })?;

        // 2. Map provider transactions to domain type
        let transactions: Vec<Transaction> = page.items.into_iter()
            .map(|t| map_to_domain_transaction(t))
            .collect();

        // 3. Determine pagination state
        let state = if page.has_more {
            BatchLoadingState::HasMore(AcmeBatchInfo {
                start_date: batch_info.start_date,
                offset: batch_info.offset + PAGE_LIMIT,
                cursor_token: page.next_cursor,
            })
        } else {
            // Encode a cursor for the client to resume from later
            let cursor = encode_cursor(&batch_info);
            BatchLoadingState::Finished(cursor)
        };

        Ok(DataBatch { transactions, state })
    }
}
```

**Key points (Path A):**

- `TransactionSyncService` calls `load_batch` in a loop until
  `BatchLoadingState::Finished` is returned.
- Each batch's transactions are emitted to a bounded channel with
  backpressure -- the next `load_batch` call only happens after the
  consumer reads from the channel.
- The final `Cursor` string is returned to the gRPC client so it can
  resume from where it left off on the next sync.
- Filter transactions by `options.end_timestamp` if the provider does
  not support server-side date filtering, and **keep a record that
  settled after it for the next sync** (RFC-0019 B4): leave it out of
  this sync's snapshot and resume the next window at this one's end, so
  the next day's sync delivers it as new. A record left in the snapshot
  is not delivered again and is never claimed.
- **The cursor carries the day and is tagged under the enclave's key**
  (RFC-0019 B3). Hold a `bdp_sync_adapter::cursor::CursorKeys` slot (the
  binary creates it empty, hands it to the integration and to
  `bdp_tee_boot::boot_prover`, which installs the key), write
  `options.worldwide_day` into every cursor you issue, tag it with
  `CursorKeys::tag` (or use `CursorState` from the same module), and on
  resume authenticate the cursor and refuse a request whose day is not
  later than the cursor's (`cursor::ensure_later_day`, which returns the
  typed `DomainError::WorldwideDayNotAfterCursor`) before fetching
  anything. A cursor that does not decode or verify is
  `DomainError::InvalidCursor`; there is no other cursor format to fall
  back to. `BatchInfo::try_from_after` holds no key: carry the raw
  cursor in the batch state, or read it unauthenticated there and decode
  it again, authenticated, in the integration.
- Set `transaction.is_mutable` appropriately -- mutable transactions are
  tracked by the delta sync snapshot system.
- **A continuation must keep returning mutable records.** The snapshot
  diff reports a mutable (pending) record that stops appearing in a
  fetch as `Removed`, and drops an immutable one that leaves the window
  silently. So a cursor that resumes from the previous window's end and
  filters on the initiation date alone loses every pending record on the
  first continuation, and never reports its settlement. Resume from the
  oldest still-mutable record instead (Yapily and Teller carry
  `oldest_mutable_tx` in their cursor), or widen the query the way the
  mock does: the window on the initiation date **plus every still-pending
  record and every record settled since the window start**, so a record
  appears while pending, once more when it settles (a `Modified`), and
  then leaves the window as an immutable record. Exclude cancelled
  records outright; that reads as `Removed`, which is right.

### The raw read: RawTransactionIntegration (both paths)

Whichever path the sync takes, the provider also implements
`RawTransactionIntegration` (RFC-0021): a date-range read that
`ListRawTransactions` serves beside the sync.

```rust
impl RawTransactionIntegration for AcmeIntegration {
    /// Position of the next page: an offset, a provider cursor.
    type Page = AcmeRawPage;

    async fn load_raw(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: RawLoadingOptions<Self::Page>,
    ) -> Result<RawBatch<Self::Page>, DomainError> {
        // Fetch one page of [options.start_timestamp, options.end_timestamp).
        // options.page is None for the first page.
    }
}
```

- **No side effects.** Read and write no sync state, and persist nothing.
  If the provider has a stateful delta endpoint, do not use it here: read
  the range through an endpoint that has no cursor.
- **Filter nothing by eligibility.** Return pending, posted and cancelled
  records, consumption or not.
- **Keep the direction.** The domain `Transaction` carries an unsigned
  amount. Split your mapper so that one function returns the `Transaction`
  and the `Direction` the provider's sign gave; the sync path drops the
  direction, the raw path keeps it. A zero amount is `Unspecified`.
- **Exact bounds are the caller's.** A page may hold records outside the
  range (whole calendar days, records newer than the range on the way
  down a newest-first list). The orchestrator applies `[start, end)` and
  drops an id a later page repeats. Return `next: None` once the range is
  exhausted, and never a `next` equal to the page you were asked for: the
  orchestrator ends the read with an error when it sees one.
- **Map errors as the sync does**, so a caller sees the same
  `ReauthorizationRequired` or `TemporarilyUnavailable` from either RPC.

### Path B: TransactionSyncIntegration (native sync)

Use this path when the provider API already supports delta sync --
returning pre-computed Added/Modified/Removed changes. In this case
you do **not** need `TransactionIntegration` or `TransactionSyncAdapter`
at all; you implement `TransactionSyncIntegration` directly and wire it
straight into `TransactionSyncService`.

```rust
use bank_data_provider_core::transaction::*;
use bank_data_provider_core::*;

impl TransactionSyncIntegration for AcmeIntegration {
    type BatchInfo = AcmeBatchInfo;

    async fn load_changes(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: LoadingOptions<AcmeBatchInfo>,
    ) -> Result<ChangeBatch<AcmeBatchInfo>, DomainError> {
        let batch_info = options.batch_info;

        // 1. Call the provider's native sync endpoint
        let sync_response = self.client
            .sync_transactions(
                consent_token,
                account_id,
                batch_info.sync_cursor.as_deref(),
            )
            .await
            .map_err(|e| DomainError::ProviderError {
                message: e.to_string(),
            })?;

        // 2. Map provider changes to domain TransactionChange
        let changes: Vec<TransactionChange> = sync_response.items.into_iter()
            .map(|item| match item.change_type {
                ProviderChangeType::Added => {
                    TransactionChange::Added(map_to_domain_transaction(item.transaction))
                }
                ProviderChangeType::Modified => {
                    TransactionChange::Modified(map_to_domain_transaction(item.transaction))
                }
                ProviderChangeType::Removed => {
                    TransactionChange::Removed { id: item.transaction_id }
                }
            })
            .collect();

        // 3. Determine pagination state
        let state = if sync_response.has_more {
            BatchLoadingState::HasMore(AcmeBatchInfo {
                sync_cursor: Some(sync_response.next_cursor),
                ..batch_info
            })
        } else {
            let cursor = encode_cursor(&sync_response.next_cursor);
            BatchLoadingState::Finished(cursor)
        };

        Ok(ChangeBatch { changes, state })
    }
}
```

**Key points (Path B):**

- No `SnapshotStore` or `TransactionSyncAdapter` needed -- the provider
  computes deltas natively, so there are no content-hash snapshots to
  store.
- `TransactionSyncService` calls `load_changes` in the same paginated
  loop with backpressure, identical to Path A from the service's
  perspective.
- The `BatchInfo` type typically wraps the provider's sync cursor rather
  than a date offset.
- The `BatchInfo::try_from_after` method should handle both
  `After::Cursor` (resume from provider sync cursor) and
  `After::StartDate` (initial sync from a date).

---

## Step 7 -- Implement the consent callback (if applicable)

Most bank aggregators use a redirect-based authorization flow:

1. `ConsentIntegration::initialize` returns an `authorization_url`
2. User completes bank authorization in their browser
3. Provider redirects back to your callback URL with tokens/status

**Per-consent callback URLs (recommended):** Embed the `consent_id` in
the callback URL path (e.g. `/callback/{consent_id}`) during
`initialize()`. This ensures safe concurrent consent flows — each
redirect targets exactly one consent, avoiding `find_by` full-table
scans that are racy when multiple consents are in-flight. The Plaid
implementation uses this pattern.

Create an HTTP handler for this callback:

```rust
pub struct AcmeCallbackHandler<S> {
    store: Arc<S>,
}

impl<S> AcmeCallbackHandler<S>
where
    S: ConsentStore<AcmeProviderData>,
{
    pub async fn process_callback(
        &self,
        consent_id: &str,
    ) -> Result<(), DomainError> {
        // 1. Look up the consent by ID (O(1) via get_by_id)
        let mut record = self.store
            .get_by_id(consent_id)
            .await?
            .ok_or(DomainError::ConsentNotFound {
                consent_id: consent_id.to_string(),
            })?;

        // 2. Validate state
        if record.status != ConsentRecordStatus::AwaitingAuthorization {
            return Err(DomainError::ProviderError {
                message: format!("Consent {} not awaiting authorization", consent_id),
            });
        }

        // 3. Exchange tokens / store credentials and mark as authorized
        record.provider_data.access_token = Some(exchange_token(/* ... */));
        record.status = ConsentRecordStatus::Authorized;
        record.updated_at = Utc::now();
        self.store.update(record).await?;

        Ok(())
    }
}
```

The callback handler accesses the consent store directly (not through
`ConsentService`) because it needs provider-specific queries. Use
`get_by_id` for O(1) lookups when the consent_id is available in the
callback URL. Fall back to `find_by` only when the provider includes a
provider-specific token (not the consent_id) in the redirect.

---

## Step 8 -- Wire the server binary

Create `src/bin/acme-server.rs`. This binary wires together all layers
and runs the gRPC + HTTP servers concurrently.

The wiring differs depending on which transaction trait you implemented
in Step 6.

### Path A wiring (TransactionIntegration + TransactionSyncAdapter)

```rust
use std::sync::Arc;
use std::time::Duration;
use bdp_core::consent::{ConsentServiceOrchestrator, ConsentStore};
use bdp_core::account::AccountServiceOrchestrator;
use bdp_kv_store::NamespaceConfig;
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_kv_store_sql::SqlKvStore;
use bdp_store::{ConsentStoreKv, SnapshotStoreKv, CommitmentStoreKv};
use bdp_fingerprint::FingerprintClient;
use bdp_sync_fingerprint::TransactionSyncFingerprinter;
use bdp_exchange_rate::GrpcExchangeRateSource;
use bdp_reference_rate::{reference_certs_router, CheckedExchangeRateSource, KvChainStore, ReferenceRates};
use bdp_sync_exchange_rate::TransactionSyncExchangeRate;
use bdp_sync_prover::TransactionSyncProver;
use bdp_tee_local::LocalEnclave;

/// Default configuration embedded at compile time.
const DEFAULT_CONFIG: &str = include_str!("../../resources/default.conf");

/// Namespace configs for all stores.
fn store_namespaces(retention: Duration) -> Vec<NamespaceConfig> {
    vec![
        NamespaceConfig::new("consent_records"),
        NamespaceConfig::new("pending_index"),
        NamespaceConfig::new("snapshots").with_ttl(retention),
        NamespaceConfig::new("sync_state").with_ttl(retention),
        NamespaceConfig::new("sync_heads"), // RFC-0012: per-account lease and sequence
        NamespaceConfig::new("plaid_sync").with_ttl(retention), // RFC-0020: held Plaid changes
        NamespaceConfig::new("instances"),  // RFC-0012: instance heartbeat
        NamespaceConfig::new("reference_certs"), // RFC-0018: observed bank certificate chains
        NamespaceConfig::new("store_meta"), // RFC-0014: envelope epoch ledger
    ]
}

/// Generic over store backends -- supports both in-memory and RocksDB.
async fn run_server<CS, SS, SSS>(
    config: AcmeConfig,
    consent_store: Arc<CS>,
    snapshot_store: Arc<SS>,
    commitment_store: Arc<SSS>,
    integration: Arc<AcmeIntegration>,
) where
    CS: ConsentStore<AcmeProviderData> + 'static,
    SS: SnapshotStore + 'static,
    SSS: SyncCommitmentStore<VerkleTreeState> + 'static,
{
    // 1. Orchestration services
    let consent_service = Arc::new(
        ConsentServiceOrchestrator::new(
            integration.clone(),
            consent_store.clone(),
            config.consent.max_confirmation_age_secs,
        )
    );

    // 2. Wrap integration with snapshot tracking for delta sync
    let tracked_integration = Arc::new(
        TransactionSyncAdapter::new(integration.clone(), snapshot_store)
    );

    // 3. Wrap with commitment proofs
    let commitment_pipeline = Arc::new(
        TransactionSyncCommitment::new(tracked_integration, commitment_store)
    );

    // 4. Wrap with settlement-amount conversion (RFC-0017). Wraps the
    // commitment stage and is wrapped by the fingerprint stage: a record is
    // claimed into the deduplication batch only once it is settled, so the
    // claim reads this stage's verdict. `exchange_rate` is a required config
    // section with the same shape as `fingerprint`; the conversion happens
    // only for requests that name a `settlement_currency`. The source takes
    // a page's rates in one batch call and caches them for the sync; the
    // stage owns the cache.
    //
    // RFC-0018: every quoted rate is checked against the central banks. The
    // reference cache warm-starts here, before serving, and keeps the
    // certificate chains the banks presented in `reference_certs`, which the
    // management server serves at /tee/reference-certs/{leaf}. `boot`
    // refuses `mode = "refuse"` with the check disabled. In practice
    // `bdp_tee_boot::boot_prover` does all of this for you.
    let reference_certs = Arc::new(KvChainStore::new(stores.reference_certs.clone()));
    let reference = ReferenceRates::boot(
        &config.exchange_rate.reference,
        reference_certs.clone(),
        metrics.clone(),
    )
    .await?;
    let rate_source = Arc::new(CheckedExchangeRateSource::new(
        GrpcExchangeRateSource::new(&config.exchange_rate)?,
        reference,
    ));
    let converted_pipeline = Arc::new(
        TransactionSyncExchangeRate::new(
            commitment_pipeline,
            rate_source,
            metrics.clone(),
        )
    );

    // 4b. Wrap with cross-provider deduplication fingerprints, over the
    // conversion: under a settlement currency only a settled record is
    // claimed (and under `refuse`, only one whose rate was checked).
    let fingerprint_client = Arc::new(FingerprintClient::new(&config.fingerprint));
    let fingerprint_pipeline = Arc::new(
        TransactionSyncFingerprinter::new(
            converted_pipeline,
            fingerprint_client,
            config.fingerprint.attester,
            config.fingerprint.window(),
            metrics.clone(),
        )
    );

    // 5. Wrap with TEE attestation + per-change signing (RFC-0004)
    // The runtime manifest discloses the data source (RFC-0008 §4.5); the
    // enclave binds its digest into the boot identity report. Refuses the
    // all-zero key unless `tee.allow_insecure_sealing_key` is set.
    let runtime_manifest = RuntimeManifest {
        provider: "myprovider".to_string(),
        build_profile: BuildProfile::from_devmode(cfg!(feature = "devmode")),
        effective_base_url: config.effective_base_url().to_string(),
        provider_environment: config.environment.clone(),
        bank_identifier_scheme: config.bank_identifier_scheme.to_string(),
        credential_id: config.public_client_id.clone(), // never a secret
        sealing_key_is_zero: config.tee.sealing_key_is_zero(),
        peer_measurements: config.tee.snp.peer_measurement_bytes().expect("hex"),
        srs_digest, // from install_srs_from_spec(&config.commitment.srs).await
        // No committee field: the committee is disclosed per seal (RFC-0015).
        // RFC-0016: the jurisdiction the provider serves (the production
        // policy requires bank_identifier_scheme to fit it) and the digests
        // of the CA bundle in `upstream_ca_file`; build the HTTP client with
        // the same bundle (`tls_certs_only`) so the pins mean something.
        jurisdiction: config.jurisdiction.clone(),
        upstream_pins, // upstream_pins_from_pem(&ca_pem), or empty for the platform store
    };
    // RFC-0012: the commitment stage takes `SyncHeadStoreKv` over the
    // `sync_heads` namespace and a lease duration, and serializes syncs
    // per (consent, account); see the `-server.rs` binaries.
    // RFC-0014: the consent service takes `.with_eraser(KvConsentEraser over
    // snapshots / sync_state / sync_heads / plaid_sync)` so deletes cascade, and the binary
    // spawns `run_retention_janitor` with `consent.retention`; the sealed
    // namespaces go into an `EnvelopeRuntime` with a `KvEpochLedger` over
    // `store_meta` so the key can rotate.
    // `tee.platform` picks the software enclave or the AMD SEV-SNP profile.
    let enclave = Arc::new(build_enclave(&config.tee, runtime_manifest).expect("tee config"));
    let prover_pipeline = Arc::new(
        TransactionSyncProver::new(fingerprint_pipeline, enclave)
    );

    // 6. Account service
    let account_service = Arc::new(
        AccountServiceOrchestrator::new(consent_service.clone(), integration.clone())
    );

    // 7. gRPC wrappers and server startup ...
    // Use prover_pipeline as the TransactionSyncIntegration for
    // the TransactionSyncOrchestrator.
}
```

### Path B wiring (TransactionSyncIntegration — native sync)

```rust
use bdp_fingerprint::FingerprintClient;
use bdp_sync_fingerprint::TransactionSyncFingerprinter;
use bdp_exchange_rate::GrpcExchangeRateSource;
use bdp_sync_exchange_rate::TransactionSyncExchangeRate;
use bdp_sync_prover::TransactionSyncProver;
use bdp_tee_local::LocalEnclave;

async fn run_server<CS, SSS>(
    config: AcmeConfig,
    consent_store: Arc<CS>,
    commitment_store: Arc<SSS>,
    integration: Arc<AcmeIntegration>,
) where
    CS: ConsentStore<AcmeProviderData> + 'static,
    SSS: SyncCommitmentStore<VerkleTreeState> + 'static,
{
    let consent_service = Arc::new(
        ConsentServiceOrchestrator::new(
            integration.clone(),
            consent_store.clone(),
            config.consent.max_confirmation_age_secs,
        )
    );

    // No TransactionSyncAdapter -- the integration already provides changes.
    // No SnapshotStore needed.
    // Still wrap with commitment proofs and TEE attestation.
    let commitment_pipeline = Arc::new(
        TransactionSyncCommitment::new(integration.clone(), commitment_store)
    );

    // Settlement-amount conversion above the commitment stage (RFC-0017),
    // every quoted rate checked against the central banks (RFC-0018) — see
    // Path A for the reference boot and the certificate endpoint.
    let reference = ReferenceRates::boot(
        &config.exchange_rate.reference,
        Arc::new(KvChainStore::new(stores.reference_certs.clone())),
        metrics.clone(),
    )
    .await?;
    let rate_source = Arc::new(CheckedExchangeRateSource::new(
        GrpcExchangeRateSource::new(&config.exchange_rate)?,
        reference,
    ));
    let converted_pipeline = Arc::new(
        TransactionSyncExchangeRate::new(
            commitment_pipeline,
            rate_source,
            metrics.clone(),
        )
    );

    // Fingerprints over the conversion: only a settled record is claimed.
    let fingerprint_client = Arc::new(FingerprintClient::new(&config.fingerprint));
    let fingerprint_pipeline = Arc::new(
        TransactionSyncFingerprinter::new(
            converted_pipeline,
            fingerprint_client,
            config.fingerprint.attester,
            config.fingerprint.window(),
            metrics.clone(),
        )
    );

    // The runtime manifest discloses the data source (RFC-0008 §4.5); the
    // enclave binds its digest into the boot identity report. Refuses the
    // all-zero key unless `tee.allow_insecure_sealing_key` is set.
    let runtime_manifest = RuntimeManifest {
        provider: "myprovider".to_string(),
        build_profile: BuildProfile::from_devmode(cfg!(feature = "devmode")),
        effective_base_url: config.effective_base_url().to_string(),
        provider_environment: config.environment.clone(),
        bank_identifier_scheme: config.bank_identifier_scheme.to_string(),
        credential_id: config.public_client_id.clone(), // never a secret
        sealing_key_is_zero: config.tee.sealing_key_is_zero(),
        peer_measurements: config.tee.snp.peer_measurement_bytes().expect("hex"),
        srs_digest,
        jurisdiction: config.jurisdiction.clone(), // RFC-0016
        upstream_pins,                             // RFC-0016
    };
    let enclave = Arc::new(bdp_tee_boot::local_enclave(&config.tee, runtime_manifest).expect("tee config"));
    let prover_pipeline = Arc::new(
        TransactionSyncProver::new(fingerprint_pipeline, enclave)
    );

    let account_service = Arc::new(
        AccountServiceOrchestrator::new(consent_service.clone(), integration.clone())
    );

    // gRPC wrappers and server startup ...
    // Use prover_pipeline as the TransactionSyncIntegration.
}
```

### Store backend selection

Both paths use HOCON-driven store selection via `KvStore` backends:

```rust
#[volo::main]
async fn main() {
    let config = load_config();
    let integration = Arc::new(AcmeIntegration::new(/* ... */));
    let retention = Duration::from_secs(86400 * 21); // 21 days

    match config.store_type.as_str() {
        "inmemory" => {
            let backend = InMemoryBackend::open(&store_namespaces(retention));
            // RFC-0010: seal the consent namespaces under the enclave-derived
            // key (an `EnvelopeKeyring` filled in after `build_enclave`).
            let consent_store = Arc::new(ConsentStoreKv::new(
                EnvelopeKvStore::new(backend.namespace("consent_records"), "consent_records", envelope.clone(), envelope_config),
                EnvelopeKvStore::new(backend.namespace("pending_index"), "pending_index", envelope.clone(), envelope_config),
                EnvelopeKvStore::new(backend.namespace("provider_ref_index"), "provider_ref_index", envelope.clone(), envelope_config),
            ));
            let snapshot_store = Arc::new(SnapshotStoreKv::new(
                backend.namespace("snapshots"),
            ));
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend.namespace("sync_state"),
            ));
            run_server(config, consent_store, snapshot_store, commitment_store, integration).await;
        }
        "sql" => {
            let pool = bdp_kv_store_sql::sqlx::postgres::PgPoolOptions::new()
                .max_connections(config.sql_pool_size)
                .connect(&config.sql_connection_string)
                .await
                .expect("failed to connect to PostgreSQL");
            let backend = SqlKvStore::open(Arc::new(pool), &store_namespaces(retention))
                .await
                .expect("failed to initialize SQL store");
            let consent_store = Arc::new(ConsentStoreKv::new(
                backend.namespace("consent_records").expect("ns"),
                backend.namespace("pending_index").expect("ns"),
            ));
            let snapshot_store = Arc::new(SnapshotStoreKv::new(
                backend.namespace("snapshots").expect("ns"),
            ));
            let commitment_store = Arc::new(CommitmentStoreKv::<_, VerkleTreeState>::new(
                backend.namespace("sync_state").expect("ns"),
            ));
            run_server(config, consent_store, snapshot_store, commitment_store, integration).await;
        }
        _ => panic!("unsupported store type"),
    }
}
```

**Key wiring details:**

- **Path A**: Each domain store (`ConsentStoreKv`, `SnapshotStoreKv`,
  `CommitmentStoreKv`) wraps one or more `KvStore` namespaces.
  `TransactionSyncAdapter` wraps your raw `TransactionIntegration` to add
  delta sync via content-hash snapshots.
- **Path B**: No `SnapshotStore` or `TransactionSyncAdapter` needed.
  Your integration is passed directly to the commitment pipeline because
  it already implements `TransactionSyncIntegration`.
- **Both paths**: `TransactionSyncExchangeRate` wraps the commitment
  pipeline to add each consumption record's settlement amount (RFC-0017),
  `TransactionSyncFingerprinter` wraps that to add each claimed record's
  cross-provider deduplication fingerprint — claiming, under a settlement
  currency, only records that were settled — and `TransactionSyncProver`
  wraps that to add per-change Ed25519 signing and TEE attestation
  (RFC-0004). An unreachable fingerprint or exchange-rate service fails the
  sync request with `UNAVAILABLE` so the consumer can retry it, rather than
  delivering records it cannot claim and will never be sent again; both
  stages sign straight through to the prover, so the signing payload is the
  same whether they are present or not. The `LocalEnclave` is
  used for development; production deployments will use a
  platform-specific enclave implementation.
- Store backends are selected via HOCON config: `InMemoryBackend` for
  testing, `SqlKvStore` (Postgres-backed) for production (with
  per-namespace TTL for automatic retention cleanup).

**Wiring diagram (Path A):**

```mermaid
graph TD
    CLIENT["AcmeClient"]
    INT["AcmeIntegration<br/><i>ConsentIntegration +<br/>TransactionIntegration +<br/>AccountIntegration</i>"]
    TSA["TransactionSyncAdapter<br/><i>adds delta sync via snapshots</i>"]
    TSC["TransactionSyncCommitment<br/><i>Verkle tree proofs</i>"]
    TSF["TransactionSyncFingerprinter<br/><i>deduplication fingerprints</i>"]
    TSP["TransactionSyncProver<br/><i>Ed25519 signing + TEE attestation</i>"]
    CS["ConsentService"]
    AS["AccountService"]
    STORES["ConsentStoreKv / SnapshotStoreKv / CommitmentStoreKv<br/><i>bdp-store</i>"]
    KV["KvStore<br/><i>InMemoryBackend or SqlKvStore</i>"]
    FS["Fingerprint Service<br/><i>cross-provider dedup</i>"]

    CLIENT --> INT
    INT --> CS
    INT --> TSA
    TSA --> TSC
    TSC --> TSF
    TSF --> TSP
    TSF --> FS
    INT --> AS
    CS --> STORES
    TSA --> STORES
    TSC --> STORES
    STORES --> KV
```

**Wiring diagram (Path B):**

```mermaid
graph TD
    CLIENT["AcmeClient"]
    INT["AcmeIntegration<br/><i>ConsentIntegration +<br/>TransactionSyncIntegration +<br/>AccountIntegration</i>"]
    TSC["TransactionSyncCommitment<br/><i>Verkle tree proofs</i>"]
    TSF["TransactionSyncFingerprinter<br/><i>deduplication fingerprints</i>"]
    TSP["TransactionSyncProver<br/><i>Ed25519 signing + TEE attestation</i>"]
    CS["ConsentService"]
    AS["AccountService"]
    STORES["ConsentStoreKv / CommitmentStoreKv<br/><i>bdp-store</i>"]
    KV["KvStore<br/><i>InMemoryBackend or SqlKvStore</i>"]
    FS["Fingerprint Service<br/><i>cross-provider dedup</i>"]

    CLIENT --> INT
    INT --> CS
    INT --> TSC
    TSC --> TSF
    TSF --> TSP
    TSF --> FS
    INT --> AS
    CS --> STORES
    TSC --> STORES
    STORES --> KV
```

---

## Step 9 -- Add tests

### Unit tests for domain mapping

Test that your provider's API response types map correctly to domain types:

```rust
#[test]
fn test_account_mapping() {
    let acme_account = AcmeAccount { /* provider fields */ };
    let domain_account = map_to_domain_account(acme_account);
    assert_eq!(domain_account.id, "expected-id");
}
```

### Integration tests with wiremock

Use `wiremock` to mock the provider's HTTP API:

```rust
#[tokio::test]
async fn test_initialize_consent() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/consents"))
        .respond_with(ResponseTemplate::new(200).set_body_json(/* ... */))
        .mount(&mock_server)
        .await;

    let client = AcmeClient::new_with_base_url(&mock_server.uri(), "test-key");
    let integration = AcmeIntegration::new(Arc::new(client));
    let backend = InMemoryBackend::open(&[
        NamespaceConfig::new("consent_records"),
        NamespaceConfig::new("pending_index"),
    ]);
    let store = Arc::new(ConsentStoreKv::new(
        backend.namespace("consent_records"),
        backend.namespace("pending_index"),
    ));
    let service = ConsentServiceOrchestrator::new(Arc::new(integration), store, 300);

    let result = service
        .initialize_consent("bank-1", "installation-1", "https://redirect.example.com", "en")
        .await
        .unwrap();

    assert!(!result.consent_id.is_empty());
    assert!(result.authorization_url.starts_with("https://"));
}
```

### End-to-end consent flow test

Test the full lifecycle: initialize -> callback -> get_auth_token -> list_accounts:

```rust
#[tokio::test]
async fn test_full_consent_flow() {
    let mock_server = MockServer::start().await;
    // Mount mocks for all API calls...

    // 1. Initialize consent
    let init = service.initialize_consent(...).await.unwrap();

    // 2. Simulate callback
    callback_handler.process_callback(CallbackParams {
        consent_id: init.consent_id.clone(),
        access_token: "test-token".to_string(),
        error: None,
    }).await.unwrap();

    // 3. Verify token is accessible
    let token = service.get_auth_token(&init.consent_id).await.unwrap();
    assert_eq!(token, Some("test-token".to_string()));

    // 4. List accounts
    let accounts = account_service.list_accounts(&init.consent_id).await.unwrap();
    assert!(!accounts.is_empty());
}
```

---

## Delta Sync Support

When a client provides a cursor from a previous sync, the system
streams only the changes since the last sync:

- **Added** -- transactions present now but not before
- **Modified** -- transactions present in both but with different content
- **Removed** -- transactions in the previous set but no longer present

How changes are produced depends on which path you chose in Step 6:

**Path A (TransactionIntegration + TransactionSyncAdapter):** The adapter
wraps your raw batch loading with a `SnapshotStore`. It computes
SHA-256 content hashes of mutable transactions, compares them against
the previous snapshot, and emits the diff. You do not need to implement
any change detection logic -- just ensure:

1. `Transaction.is_mutable` is set correctly (mutable transactions are
   tracked for changes; immutable ones are only reported as Added)
2. `Transaction` fields are populated consistently so the content hash
   is stable for unchanged transactions

The content hash covers: `id`, `bic`, `name`, `status`, `amount`
(currency, base, atto), `initiation_date`, `settlement_date`, and
`is_consumption`. It intentionally excludes `is_mutable`.

**Path B (TransactionSyncIntegration):** Your provider returns
pre-computed changes directly. No snapshots are stored, no hashing is
performed by the framework. Your `load_changes` implementation is
responsible for producing correct Added/Modified/Removed items.

---

## Checklist

- [ ] API client (`client.rs`) with typed request/response
- [ ] `AcmeProviderData` struct with `Serialize + Deserialize` (consent-level provider state)
- [ ] `AcmeBatchInfo` struct + `BatchInfo` impl (pagination state)
- [ ] `ConsentIntegration` implementation (returns `DomainError`):
  - [ ] `features` populated in `ConsentInitResult` (use `vec![]` if none)
  - [ ] `refresh_consent_status` implemented for force-refresh support
  - [ ] `extend_consent` overridden if the provider has a lightweight extension API
- [ ] `AccountIntegration` implementation (returns `DomainError`)
- [ ] Transaction loading — **one** of:
  - [ ] `TransactionIntegration` (Path A: raw batches, delta sync via `TransactionSyncAdapter`)
  - [ ] `TransactionSyncIntegration` (Path B: native sync, provider returns changes directly)
- [ ] `RawTransactionIntegration` (both paths: the date-range read of RFC-0021, with each transaction's direction), wired into the server binary through `RawTransactionOrchestrator`
- [ ] Callback handler (if redirect-based auth flow)
- [ ] Configuration via HOCON with `KvStore` backend selection (in-memory / RocksDB)
- [ ] Server binary wiring with `NamespaceConfig` + `ConsentStoreKv` / `CommitmentStoreKv`:
  - Path A: additionally requires `SnapshotStoreKv` + `TransactionSyncAdapter` wrapping the integration
  - Path B: integration passed directly to `TransactionSyncCommitment` (no `SnapshotStoreKv`, no `TransactionSyncAdapter`)
- [ ] Runtime manifest assembled from the resolved config (RFC-0008 §4.5), including `jurisdiction` and `upstream_pins` (RFC-0016)
- [ ] `upstream_ca_file` honoured by the HTTP client (`reqwest` `tls_certs_only` over the same bundle the manifest discloses) and a production `SourcePolicy` entry for the provider's host, environment and jurisdiction → scheme pair
- [ ] Unit tests for domain mapping
- [ ] Integration tests with mocked HTTP API
- [ ] End-to-end consent flow test
- [ ] Crate added to workspace members in root `Cargo.toml`
- [ ] README.md for the crate
