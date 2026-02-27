# RFC-0001: GetConsent Force Refresh from Downstream Provider

- **Status**: Implemented
- **Created**: 2026-02-22

## Problem Statement

When a user completes bank authorization through the Yapily hosted pages flow, the
consent may be successfully granted at the bank level but fail to transition locally
due to misconfiguration in the hosted page setup (e.g. wrong callback URL, missing
redirect parameters). In this scenario:

- The **Yapily API** reports the consent as `AUTHORIZED` with a valid `consent_token`.
- The **local store** still shows the consent as `AwaitingAuthorization` (mapped to
  `PENDING` in the gRPC API) because the callback never arrived or failed silently.

Currently, `GetConsent` only reads from the local store and never queries the
downstream provider. There is no mechanism to detect or reconcile this drift.

### Current GetConsent Flow

```mermaid
sequenceDiagram
    participant CLI as CLI / Client
    participant gRPC as gRPC Service
    participant Orch as ConsentService
    participant Store as ConsentStore

    CLI->>gRPC: GetConsent(consent_id)
    gRPC->>Orch: get_consent(consent_id)
    Orch->>Store: get_by_id(consent_id)
    Store-->>Orch: ConsentRecord (local status only)
    Orch-->>gRPC: ConsentInfo
    gRPC-->>CLI: GetConsentResponse
```

The downstream provider is never consulted. If the local status is stale, the client
has no way to fix it except by manually manipulating the store.

## Proposed Solution

Add an optional `force_refresh` boolean parameter to the `GetConsent` RPC. When set
to `true`, the orchestration layer queries the downstream provider for the current
consent status and reconciles any differences before returning the response.

### Proposed GetConsent Flow with `force_refresh`

```mermaid
sequenceDiagram
    participant CLI as CLI / Client
    participant gRPC as gRPC Service
    participant Orch as ConsentService
    participant Store as ConsentStore
    participant Provider as ConsentIntegration
    participant API as Yapily API

    CLI->>gRPC: GetConsent(consent_id, force_refresh=true)
    gRPC->>Orch: get_consent(consent_id, force_refresh=true)
    Orch->>Store: get_by_id(consent_id)
    Store-->>Orch: ConsentRecord (local)

    alt force_refresh == true
        Orch->>Provider: refresh_consent_status(provider_data)
        Provider->>API: GET /consents/{consentId}
        API-->>Provider: Consent { status, consent_token, ... }
        Provider-->>Orch: RefreshResult (new_status, updated provider_data)

        alt status changed
            Orch->>Store: update(record with new status + provider_data)
            Store-->>Orch: Ok
        end
    end

    Orch-->>gRPC: ConsentInfo (reconciled)
    gRPC-->>CLI: GetConsentResponse
```

### Status Reconciliation Rules

When the provider reports a status different from the local store, the following
transitions are applied:

| Local Status            | Provider Status      | Action                                                                 |
|-------------------------|----------------------|------------------------------------------------------------------------|
| `AwaitingAuthorization` | `AUTHORIZED`         | Update to `Authorized`, store `consent_token` in provider data         |
| `AwaitingAuthorization` | `REJECTED` / `FAILED`| Update to `Error`, store error detail                                  |
| `AwaitingAuthorization` | `REVOKED`            | Update to `Revoked`                                                    |
| `Authorized`            | `REVOKED`            | Update to `Revoked`                                                    |
| `Authorized`            | `EXPIRED` (inferred) | Update to `Expired`                                                    |
| `Authorized`            | `AUTHORIZED`         | No change (refresh `consent_token` if rotated)                         |
| `Revoked` / `Expired`   | any                  | No change (terminal states are not overridden)                         |

> **Key case**: `AwaitingAuthorization` -> `AUTHORIZED` is the primary scenario this
> RFC addresses. The consent was granted at the bank, but the callback failed to
> deliver the `consent_token`. Force refresh retrieves it from the Yapily API.

### Yapily AuthorisationStatus Mapping

The Yapily API returns these consent statuses, mapped as follows:

| Yapily `AuthorisationStatus`      | Domain `ConsentRecordStatus` |
|-----------------------------------|------------------------------|
| `AUTHORIZED`                      | `Authorized`                 |
| `AWAITING_AUTHORIZATION`          | `AwaitingAuthorization`      |
| `AWAITING_FURTHER_AUTHORIZATION`  | `AwaitingAuthorization`      |
| `AWAITING_RE_AUTHORIZATION`       | `Expired`                    |
| `REJECTED`                        | `Error`                      |
| `REVOKED`                         | `Revoked`                    |
| `FAILED`                          | `Error`                      |
| `CONSUMED`                        | `Expired`                    |

## Changes Required

### 1. Proto Definition (`consent.proto`)

Add `force_refresh` field to `GetConsentRequest`:

```protobuf
message GetConsentRequest {
  string consent_id = 1;

  // When true, the server queries the downstream provider for the
  // current consent status and reconciles any differences before
  // returning the response. Useful when the local status may be
  // stale (e.g. callback delivery failure).
  bool force_refresh = 2;
}
```

**No new error types needed** -- the existing `ConsentNotFoundError` suffices. If the
provider also cannot find the consent, the existing error propagation handles it.

### 2. ConsentIntegration Trait (`crates/bdp-core/src/integration/consent.rs`)

Rename `get_consent_status` to `refresh_consent_status` and change the return type to
carry both the reconciled status and any updated provider data:

```rust
/// Result of refreshing consent status from the downstream provider.
pub struct ConsentRefreshResult<D> {
    /// The provider-reported consent status, mapped to domain status.
    pub status: ConsentRecordStatus,
    /// Updated provider-specific data (e.g. newly retrieved consent_token).
    pub provider_data: D,
    /// Optional error detail if the provider reports an error state.
    pub error_detail: Option<String>,
}

pub trait ConsentIntegration: Send + Sync {
    type ProviderData: Send + Sync + Clone;

    // ... existing methods ...

    /// Query the downstream provider for the current consent status and
    /// return reconciled status with updated provider data.
    ///
    /// Called by the orchestration layer when `force_refresh` is requested.
    /// The implementation should:
    /// 1. Call the provider API to get the current consent state
    /// 2. Map the provider status to a domain `ConsentRecordStatus`
    /// 3. Extract any updated fields (e.g. consent_token) into provider data
    ///
    /// Returns `Err` if the provider API call fails. Returns `Ok` with
    /// the refreshed status and data on success.
    fn refresh_consent_status(
        &self,
        provider_data: &Self::ProviderData,
    ) -> impl Future<Output = Result<ConsentRefreshResult<Self::ProviderData>, DomainError>>
           + Send;

    // ... rest unchanged ...
}
```

### 3. ConsentOperations Trait (`crates/bdp-core/src/consent.rs`)

Update the `get_consent` signature:

```rust
pub trait ConsentOperations: Send + Sync {
    fn get_consent(
        &self,
        consent_id: &str,
        force_refresh: bool,
    ) -> impl Future<Output = Result<ConsentInfo, DomainError>> + Send;

    // ... rest unchanged ...
}
```

### 4. ConsentService Orchestration (`crates/bdp-core/src/consent.rs`)

Update the `get_consent` implementation to optionally query the provider:

```rust
async fn get_consent(
    &self,
    consent_id: &str,
    force_refresh: bool,
) -> Result<ConsentInfo, DomainError> {
    debug!(consent_id, force_refresh, "Getting consent");

    let mut record = self.store.get_by_id(consent_id).await?.ok_or_else(|| {
        DomainError::ConsentNotFound {
            consent_id: consent_id.to_string(),
        }
    })?;

    if force_refresh {
        debug!(consent_id, "Force-refreshing consent status from provider");

        let refresh = self
            .provider
            .refresh_consent_status(&record.provider_data)
            .await?;

        // Only update if provider reports a different status
        if refresh.status != record.status {
            info!(
                consent_id,
                old_status = ?record.status,
                new_status = ?refresh.status,
                "Consent status reconciled from provider",
            );

            record.status = refresh.status;
            record.provider_data = refresh.provider_data;
            record.error_detail = refresh.error_detail;
            record.updated_at = Utc::now();
            self.store.update(record.clone()).await?;
        } else if /* provider_data fields changed (e.g. token refresh) */ {
            record.provider_data = refresh.provider_data;
            record.updated_at = Utc::now();
            self.store.update(record.clone()).await?;
        }
    }

    Ok(record_to_consent_info(&record))
}
```

### 5. Yapily Integration (`implementations/bdp-yapily/src/integration.rs`)

Implement `refresh_consent_status` using the `GET /consents/{consentId}` endpoint:

```rust
async fn refresh_consent_status(
    &self,
    provider_data: &YapilyProviderData,
) -> Result<ConsentRefreshResult<YapilyProviderData>, DomainError> {
    let consent_id = provider_data
        .yapily_consent_id
        .as_ref()
        .ok_or_else(|| DomainError::Internal {
            message: "No Yapily consent ID in provider data".into(),
        })?;

    let consent_uuid: uuid::Uuid = consent_id.parse().map_err(|e| {
        DomainError::Internal {
            message: format!("Invalid Yapily consent UUID: {e}"),
        }
    })?;

    let yapily_consent = self.client.get_consent_by_id(&consent_uuid).await?;

    let (status, error_detail) = map_yapily_status(yapily_consent.status);

    let mut updated_data = provider_data.clone();
    // If Yapily reports AUTHORIZED and we have a consent_token, store it.
    if let Some(token) = yapily_consent.consent_token {
        updated_data.consent_token = Some(token);
    }

    Ok(ConsentRefreshResult {
        status,
        provider_data: updated_data,
        error_detail,
    })
}
```

### 6. Yapily Client (`implementations/bdp-yapily/src/client.rs`)

Add a high-level wrapper for retrieving consent by ID:

```rust
/// Result of getting consent details from Yapily.
pub struct YapilyConsentDetails {
    pub consent_id: uuid::Uuid,
    pub status: Option<types::AuthorisationStatus>,
    pub consent_token: Option<String>,
    pub authorized_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub institution_id: Option<String>,
}

impl YapilyClient {
    /// Retrieves consent details from Yapily.
    ///
    /// Calls `GET /consents/{consentId}`.
    pub async fn get_consent_by_id(
        &self,
        consent_id: &uuid::Uuid,
    ) -> anyhow::Result<YapilyConsentDetails> {
        let response = self
            .inner
            .get_consent_by_id(consent_id)
            .await
            .map_err(|e| anyhow::anyhow!("Yapily get consent error: {e}"))?;

        let consent = response
            .into_inner()
            .data
            .ok_or_else(|| anyhow::anyhow!("Yapily consent response missing data"))?;

        Ok(YapilyConsentDetails {
            consent_id: consent.id.unwrap_or(*consent_id),
            status: consent.status,
            consent_token: consent.consent_token,
            authorized_at: consent.authorized_at,
            expires_at: consent.expires_at,
            institution_id: consent.institution_id,
        })
    }
}
```

### 7. gRPC Service Layer (`crates/bdp-grpc/src/consent_service.rs`)

Pass `force_refresh` from the proto request to the orchestration service:

```rust
async fn get_consent(
    &self,
    req: Request<GetConsentRequest>,
) -> Result<Response<GetConsentResponse>, Status> {
    let req = req.into_inner();
    info!(
        consent_id = %req.consent_id,
        force_refresh = req.force_refresh,
        "gRPC GetConsent",
    );

    // ... validation ...

    let info = self
        .consent_service
        .get_consent(req.consent_id.as_str(), req.force_refresh)
        .await
        .map_err(|e| {
            warn!(error = %e, "GetConsent failed");
            domain_error_to_status(e)
        })?;

    Ok(Response::new(GetConsentResponse {
        consent: Some(domain_consent_to_proto(&info)),
        _unknown_fields: Default::default(),
    }))
}
```

### 8. CLI (`cli/src/main.rs`)

Add `--force-refresh` flag to the `consent get` subcommand:

```rust
ConsentAction::Get {
    #[arg(long)]
    consent_id: String,
    /// Force refresh consent status from the downstream provider
    #[arg(long, default_value_t = false)]
    force_refresh: bool,
},
```

Update the handler to pass it to the request:

```rust
ConsentAction::Get { consent_id, force_refresh } => {
    // ...
    let req = GetConsentRequest {
        consent_id: consent_id.into(),
        force_refresh,
        ..Default::default()
    };
    // ...
}
```

Usage:
```bash
# Normal get (local store only)
cli consent get --consent-id <id>

# Force refresh from provider
cli consent get --consent-id <id> --force-refresh
```

## Implementation Order

Changes should be implemented in this order, with each step leaving the
codebase in a compilable state:

1. **Proto definition** -- add `force_refresh` field to `GetConsentRequest`.
   Regenerate code. Existing callers are unaffected (default `false`).

2. **Core domain types** -- add `ConsentRefreshResult` struct.

3. **ConsentIntegration trait** -- rename `get_consent_status` to
   `refresh_consent_status` with new signature. Update Yapily and Plaid
   stubs to compile.

4. **ConsentOperations trait** -- add `force_refresh: bool` parameter to
   `get_consent`. Update `ConsentService` implementation with refresh
   logic.

5. **Yapily client** -- add `get_consent_by_id()` wrapper and
   `YapilyConsentDetails` type.

6. **Yapily integration** -- implement `refresh_consent_status` using the
   new client method and the status mapping table.

7. **gRPC service layer** -- pass `force_refresh` through to
   `get_consent`.

8. **CLI** -- add `--force-refresh` flag.

9. **Tests** -- add unit tests for status reconciliation logic, mock the
   Yapily `GET /consents/{id}` endpoint.

## Testing Strategy

### Unit Tests

- **Reconciliation logic**: Test all status transition combinations from
  the reconciliation table. Verify that `consent_token` is extracted and
  stored when transitioning from `AwaitingAuthorization` to `Authorized`.

- **No-op when status matches**: Verify that `store.update()` is not
  called when the provider reports the same status as local.

- **Terminal state protection**: Verify that locally `Revoked` or
  `Expired` consents are not overwritten even if the provider reports
  differently.

- **Provider error handling**: Verify that if the provider API fails, the
  error is propagated and the local state is not modified.

### Integration Tests (with mock Yapily server)

- **Full flow**: Initialize consent -> force-refresh while
  `AwaitingAuthorization` -> mock Yapily returns `AUTHORIZED` with token
  -> verify local status becomes `Authorized` and token is stored.

- **Callback failure recovery**: Initialize consent -> skip callback ->
  force-refresh -> verify consent becomes active with token.

## Security Considerations

- `force_refresh` triggers an external API call to Yapily. Rate limiting
  or throttling should be considered for production use to avoid hitting
  Yapily API limits.

- The `consent_token` retrieved via force-refresh is the same token that
  would have been delivered via callback. No new security surface is
  introduced.

## Alternatives Considered

### 1. Background polling

A background task could periodically poll Yapily for all
`AwaitingAuthorization` consents. This was rejected because:
- Adds operational complexity (scheduler, polling interval tuning)
- Unnecessary API calls for consents that are genuinely pending
- On-demand refresh is simpler and sufficient for the current use case

### 2. Separate `RefreshConsent` RPC

A dedicated RPC could be added instead of overloading `GetConsent`. This
was rejected because:
- Semantically, "get consent with fresh data" is a natural extension
- A separate RPC would require the client to make two calls (refresh +
  get) to see the result
- The `force_refresh` boolean keeps the API surface minimal

### 3. Always refresh on GetConsent

Always querying the provider on every `GetConsent` call was rejected
because:
- Most `GetConsent` calls only need local data
- Would add latency and unnecessary API calls to every status check
- The opt-in `force_refresh` flag gives clients control
