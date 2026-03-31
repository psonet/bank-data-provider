# RFC-0006: Consent Extension with Feature Flags

**Status:** Implemented
**Date:** 2026-02-27
**Branch:** `feat/consent-extension-yapily`

---

## Table of Contents

1. [Problem Statement](#problem-statement)
2. [Solution Overview](#solution-overview)
3. [Architecture](#architecture)
4. [API Design](#api-design)
5. [Data Flow](#data-flow)
6. [Error Hierarchy](#error-hierarchy)
7. [Provider Implementations](#provider-implementations)
8. [Proto Definitions](#proto-definitions)
9. [Configuration](#configuration)
10. [Security Assessment](#security-assessment)
11. [Legal and Compliance](#legal-and-compliance)
12. [Deployment](#deployment)
13. [Observability](#observability)
14. [Implementation Summary](#implementation-summary)
15. [Review Report](#review-report)
16. [Design Revision History](#design-revision-history)
17. [References](#references)

---

## Problem Statement

Yapily consents have a `reconfirmBy` deadline. When this deadline passes
without reconfirmation, Yapily transitions the consent to
`AWAITING_RE_AUTHORIZATION`, which maps to `Expired` in the domain model
(see RFC-0001). Once expired, the consent can no longer be used for data
access and requires full reauthorization through the bank (the `recover`
flow).

Yapily provides a `POST /consents/{consentId}/extend` endpoint (beta)
that resets the `reconfirmBy` deadline by updating `lastConfirmedAt`.
This is a lightweight TPP-side reconfirmation that does **not** require
the user to re-authenticate with their bank. This endpoint is only
available for UK OBIE consents; EU PSD2 consents require full SCA
re-authentication and cannot be extended via this mechanism.

Under PSD2 RTS Article 10, the TPP must demonstrate that the payment
service user (PSU) has performed a genuine reconfirmation action before
attesting reconfirmation to the ASPSP (via Yapily). The API design must
make this obligation explicit and enforce a recency check on the user's
confirmation.

**Provider-agnostic requirement:** The gRPC API and domain traits must
work for all providers (Yapily, Plaid, future). Plaid has no equivalent
of Yapily's `extend` endpoint -- Plaid tokens either never expire (US)
or require full user re-authentication via Link update mode (EU). The
trait and gRPC API must handle providers that do not support extension
gracefully.

---

## Solution Overview

A **consent feature flag** mechanism communicates consent capabilities
proactively. A `ConsentFeature` enum is added to both the domain model
and proto definition. During `initialize`, the provider determines which
features the consent supports (based on `country_code` from the
institution mapping) and returns them in `ConsentInitResult`. The
orchestrator persists these features in `ConsentRecord`. Clients discover
capabilities via `GetConsent`, which returns the `Consent` message with a
`repeated ConsentFeature features` field. The `extend_consent`
orchestrator method checks the stored feature flag before delegating to
the provider.

### Feature Flag Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Initialize: InitializeConsent(bank_id)
    Initialize --> UKConsent: country_code == "GB"
    Initialize --> EUConsent: country_code != "GB"

    state UKConsent {
        [*] --> HasExtension: features = [Extension]
        HasExtension --> ExtendOK: ExtendConsent
        ExtendOK --> HasExtension: reconfirmBy reset
    }

    state EUConsent {
        [*] --> NoFeatures: features = []
        NoFeatures --> ExtendBlocked: ExtendConsent attempt
        ExtendBlocked --> NoFeatures: ConsentFeatureNotSupported
    }

    state LegacyConsent {
        [*] --> EmptyFeatures: serde default = []
        EmptyFeatures --> LegacyBlocked: ExtendConsent attempt
        LegacyBlocked --> EmptyFeatures: ConsentFeatureNotSupported
    }
```

### Key Design Decisions

1. **Feature flags encode capability, not reason.** The domain model
   stores `ConsentFeature::Extension` (the capability), not
   `country_code: "GB"` (the reason). This is provider-agnostic and
   client-discoverable.

2. **Two-level error hierarchy.** `ConsentFeatureNotSupported` (consent
   lacks the feature flag) maps to gRPC `FAILED_PRECONDITION`.
   `NotSupported` (provider doesn't implement the operation) maps to
   gRPC `UNIMPLEMENTED`.

3. **Feature-guarded extend.** The orchestrator checks the feature flag
   BEFORE delegating to the provider. EU consents and legacy consents
   fail fast without any HTTP call.

4. **Default trait implementation.** `ConsentIntegration::extend_consent`
   returns `Err(DomainError::NotSupported)` by default. Providers that
   do not support extension (Mock, Plaid) inherit this default.

5. **Legacy consent backward compatibility.** `ConsentRecord.features`
   uses `#[serde(default)]`. Legacy records deserialize to `features: []`
   and are rejected with `ConsentFeatureNotSupported` -- correct behavior
   since we cannot know if they are extendable.

6. **PSD2 SCA compliance.** `user_confirmed_at: DateTime<Utc>` is
   mandatory, with configurable recency validation
   (`max_confirmation_age_secs`, default 300s, 30s future tolerance).

---

## Architecture

### System Component Diagram

```mermaid
graph TD
    CLI[CLI Client] -->|gRPC| GRPC[ConsentServiceGrpcApi]
    GRPC -->|ConsentOperations| ORCH[ConsentServiceOrchestrator]
    ORCH -->|ConsentIntegration| YAPILY[YapilyIntegration]
    ORCH -->|ConsentIntegration| FAKE[MockIntegration]
    ORCH -->|ConsentIntegration| PLAID[PlaidIntegration - WIP]
    ORCH -->|ConsentStore| STORE[ConsentStoreKv]
    YAPILY -->|HTTP/TLS| YAPI[Yapily API]

    style ORCH fill:#f9f,stroke:#333
    style STORE fill:#bbf,stroke:#333
    style YAPI fill:#fbb,stroke:#333
```

### Extend Consent Call Chain

```mermaid
graph TD
    CLI[CLI: consent extend] -->|gRPC| GRPC[ConsentServiceGrpcApi::extend_consent]
    GRPC -->|ConsentOperations| ORCH[ConsentServiceOrchestrator::extend_consent]
    ORCH -->|1. Load record| STORE[ConsentStoreKv]
    ORCH -->|2. Validate status| STATUS{status == Authorized?}
    STATUS -->|No| ERR1[InvalidConsentStatus]
    STATUS -->|Yes| FEAT{features contains Extension?}
    FEAT -->|No| ERR2[ConsentFeatureNotSupported]
    FEAT -->|Yes| RECENCY{user_confirmed_at recent?}
    RECENCY -->|No| ERR3[InvalidRequest]
    RECENCY -->|Yes| PROVIDER{Provider}
    PROVIDER -->|Yapily UK| YAP[YapilyIntegration::extend_consent]
    PROVIDER -->|Fake/Plaid| DEF[Default impl: Err - NotSupported]
    YAP -->|HTTP POST| API[Yapily API: /consents/.../extend]
    API -->|ConsentExtendResult| YAP
    YAP -->|result| ORCH
    ORCH -->|6. Overwrite consent_id| ORCH
    ORCH -->|7. Update record| STORE

    style ERR1 fill:#fbb,stroke:#333
    style ERR2 fill:#fbb,stroke:#333
    style ERR3 fill:#fbb,stroke:#333
    style DEF fill:#fbb,stroke:#333
```

### Feature Discovery Flow

```mermaid
graph LR
    CLIENT[Client] -->|GetConsent| GRPC[gRPC]
    GRPC -->|ConsentInfo| CLIENT
    CLIENT -->|features contains EXTENSION?| DECIDE{Decision}
    DECIDE -->|Yes| EXTEND[Call ExtendConsent]
    DECIDE -->|No| RECOVER[Call RecoverConsent]

    style EXTEND fill:#bfb,stroke:#333
    style RECOVER fill:#fbf,stroke:#333
```

Clients call `GetConsent` to discover whether a consent supports
extension. The `Consent` message in the response includes a `features`
field. If `CONSENT_FEATURE_EXTENSION` is present, the client may call
`ExtendConsent`. If absent, the client should route to `RecoverConsent`
for re-authorization.

---

## API Design

### Domain Types (bdp-integration)

**`ConsentFeature` enum:**
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConsentFeature {
    Extension,
}
```

**`ConsentExtendResult` struct:**
```rust
pub struct ConsentExtendResult {
    pub consent_id: String,
    pub reconfirm_by: Option<DateTime<Utc>>,
}
```

**New `DomainError` variants:**
```rust
#[error("Operation not supported: {message}")]
NotSupported { message: String },

#[error("Consent {consent_id} does not support feature: {feature}")]
ConsentFeatureNotSupported { consent_id: String, feature: String },
```

### Trait Methods

**`ConsentIntegration::extend_consent` (provider-side, with default):**
```rust
fn extend_consent(
    &self,
    _provider_data: &Self::ProviderData,
    _user_confirmed_at: DateTime<Utc>,
) -> impl Future<Output = Result<
    (ConsentExtendResult, Self::ProviderData), DomainError
>> + Send {
    std::future::ready(Err(DomainError::NotSupported {
        message: "Consent extension is not supported by this provider".to_string(),
    }))
}
```

**`ConsentOperations::extend_consent` (orchestration-side):**
```rust
fn extend_consent(
    &self,
    consent_id: &str,
    user_confirmed_at: DateTime<Utc>,
) -> impl Future<Output = Result<ConsentExtendResult, DomainError>> + Send;
```

### Orchestrator Validation Pipeline

The orchestrator performs a 6-step validation before delegating:

1. **Load record** from store (`ConsentNotFound` if missing)
2. **Validate status** == `Authorized` (`InvalidConsentStatus` otherwise)
3. **Check feature flag** `features.contains(&ConsentFeature::Extension)`
   (`ConsentFeatureNotSupported` if absent)
4. **Validate recency** of `user_confirmed_at` (`InvalidRequest` if too
   old or too far in future)
5. **Delegate to provider** `ConsentIntegration::extend_consent`
6. **Overwrite** `result.consent_id` with domain consent_id, then
   **update** provider_data in store

---

## Data Flow

### Phase 1: Initialize (features set at creation time)

```mermaid
sequenceDiagram
    participant CLI as CLI / Client
    participant gRPC as ConsentServiceGrpcApi
    participant Orch as ConsentServiceOrchestrator
    participant Store as ConsentStore
    participant Provider as YapilyIntegration
    participant API as Yapily API

    CLI->>gRPC: InitializeConsent(bank_id, ...)
    gRPC->>Orch: initialize_consent(bank_id, ...)
    Orch->>Provider: initialize(bank_id, ...)
    Note over Provider: resolve(bank_id) -> InstitutionEntry
    Note over Provider: country_code == "GB"?
    Provider-->>Orch: (ConsentInitResult{features: [Extension]}, ProviderData)
    Note over Orch: Persist features in ConsentRecord
    Orch->>Store: save(ConsentRecord{features: [Extension], ...})
    Orch-->>gRPC: ConsentInitResult
    gRPC-->>CLI: InitializeConsentResponse
```

### Phase 2: Discover (client inspects features)

```mermaid
sequenceDiagram
    participant CLI as CLI / Client
    participant gRPC as ConsentServiceGrpcApi
    participant Orch as ConsentServiceOrchestrator
    participant Store as ConsentStore

    CLI->>gRPC: GetConsent(consent_id)
    gRPC->>Orch: get_consent(consent_id)
    Orch->>Store: get_by_id(consent_id)
    Store-->>Orch: ConsentRecord{features: [Extension]}
    Note over Orch: record_to_consent_info propagates features
    Orch-->>gRPC: ConsentInfo{features: [Extension]}
    Note over gRPC: Map to proto Consent
    gRPC-->>CLI: GetConsentResponse{consent{features: [EXTENSION]}}
```

### Phase 3: Extend (feature-guarded)

```mermaid
sequenceDiagram
    participant CLI as CLI / Client
    participant gRPC as ConsentServiceGrpcApi
    participant Orch as ConsentServiceOrchestrator
    participant Store as ConsentStore
    participant Provider as YapilyIntegration
    participant API as Yapily API

    CLI->>gRPC: ExtendConsent(consent_id, user_confirmed_at)
    gRPC->>Orch: extend_consent(consent_id, user_confirmed_at)
    Orch->>Store: get_by_id(consent_id)
    Store-->>Orch: ConsentRecord

    alt status != Authorized
        Orch-->>gRPC: Err(InvalidConsentStatus)
        gRPC-->>CLI: FAILED_PRECONDITION
    end

    alt features missing Extension
        Orch-->>gRPC: Err(ConsentFeatureNotSupported)
        gRPC-->>CLI: FAILED_PRECONDITION
    end

    alt user_confirmed_at too old or in future
        Orch-->>gRPC: Err(InvalidRequest)
        gRPC-->>CLI: INVALID_ARGUMENT
    end

    Orch->>Provider: extend_consent(provider_data, user_confirmed_at)
    Provider->>API: POST /consents/{consentId}/extend
    Note over Provider,API: body: {lastConfirmedAt: user_confirmed_at}
    API-->>Provider: Consent{reconfirmBy, lastConfirmedAt, status}
    Provider-->>Orch: Ok(ConsentExtendResult, updated_provider_data)
    Note over Orch: Overwrite result.consent_id with domain id
    Orch->>Store: update(record with updated provider_data)
    Orch-->>gRPC: ConsentExtendResult
    gRPC-->>CLI: ExtendConsentResponse{consent_id, reconfirm_by}
```

---

## Error Hierarchy

```mermaid
graph TD
    REQ[ExtendConsent Request] --> LOAD{1. Consent exists?}
    LOAD -->|No| E1["ConsentNotFound<br/>gRPC: NOT_FOUND"]
    LOAD -->|Yes| STATUS{2. Status == Authorized?}
    STATUS -->|No| E2["InvalidConsentStatus<br/>gRPC: FAILED_PRECONDITION"]
    STATUS -->|Yes| FEATURE{3. Has Extension feature?}
    FEATURE -->|No| E3["ConsentFeatureNotSupported<br/>gRPC: FAILED_PRECONDITION"]
    FEATURE -->|Yes| RECENCY{4. Timestamp recent?}
    RECENCY -->|No| E4["InvalidRequest<br/>gRPC: INVALID_ARGUMENT"]
    RECENCY -->|Yes| PROVIDER{5. Provider supports it?}
    PROVIDER -->|No| E5["NotSupported<br/>gRPC: UNIMPLEMENTED"]
    PROVIDER -->|Yes| OK["Success<br/>ExtendConsentResponse"]

    style E1 fill:#fbb,stroke:#333
    style E2 fill:#fbb,stroke:#333
    style E3 fill:#fbb,stroke:#333
    style E4 fill:#fbb,stroke:#333
    style E5 fill:#fbb,stroke:#333
    style OK fill:#bfb,stroke:#333
```

| Error | gRPC Code | When |
|---|---|---|
| `ConsentNotFound` | `NOT_FOUND` | Consent ID does not exist |
| `InvalidConsentStatus` | `FAILED_PRECONDITION` | Status is not `Authorized` |
| `ConsentFeatureNotSupported` | `FAILED_PRECONDITION` | Consent lacks `Extension` feature flag |
| `InvalidRequest` | `INVALID_ARGUMENT` | `user_confirmed_at` too old or too far in future |
| `NotSupported` | `UNIMPLEMENTED` | Provider does not implement extension at all |

The two-level error hierarchy distinguishes **consent-level** issues
(this consent doesn't support this feature) from **provider-level**
issues (this provider doesn't implement this operation).

---

## Provider Implementations

### Yapily

- **Feature flag set at initialize:** If `country_code == "GB"` (UK OBIE),
  `ConsentFeature::Extension` is included in `ConsentInitResult.features`.
  EU institutions (`"DE"`, `"FR"`, etc.) get empty features.

- **`extend_consent` override:** Calls `YapilyClient::extend_consent`
  which sends `POST /consents/{consentId}/extend` with
  `{ lastConfirmedAt: user_confirmed_at }`. Updates `reconfirm_by` and
  `last_confirmed_at` in `YapilyProviderData`.

- **Error handling:** Yapily 404 maps to `ConsentNotFound`.
  `ConsentTypeInvalid` (400 heuristic) maps to `NotSupported` as a
  secondary defense. The primary guard is the orchestrator's feature-flag
  check.

- **New `YapilyProviderData` fields:** `reconfirm_by: Option<DateTime<Utc>>`
  and `last_confirmed_at: Option<DateTime<Utc>>` (both `#[serde(default)]`
  for backward compatibility).

### Fake Provider

- **`initialize` returns `features: vec![]`** (fake consents do not
  support extension).
- **Inherits default `extend_consent` impl** returning `NotSupported`.

### Plaid (WIP)

- Plaid has no API equivalent to Yapily's extend endpoint.
- Plaid access tokens are non-expiring for most US institutions.
- EU/UK Plaid Items with expiring consent require full user re-auth via
  Link update mode.
- When `PlaidIntegration` implements `ConsentIntegration`, it will
  inherit the default `extend_consent` returning `NotSupported`.

---

## Proto Definitions

### consent.proto

```protobuf
enum ConsentFeature {
  CONSENT_FEATURE_UNSPECIFIED = 0;
  CONSENT_FEATURE_EXTENSION = 1;
}

message Consent {
  // ... existing fields 1-5, 9 ...
  repeated ConsentFeature features = 6;  // Uses gap in field numbers
}
```

### consent_service.proto

```protobuf
rpc ExtendConsent(ExtendConsentRequest) returns (ExtendConsentResponse);

message ExtendConsentRequest {
  string consent_id = 1;
  google.protobuf.Timestamp user_confirmed_at = 2;
}

message ExtendConsentResponse {
  string consent_id = 1;
  optional google.protobuf.Timestamp reconfirm_by = 2;
}
```

### errors.proto

```protobuf
message OperationNotSupportedError { string message = 1; }
message ConsentFeatureNotSupportedError {
  string consent_id = 1;
  string feature = 2;
}
```

---

## Configuration

### New Configuration Key

| Key | Default | Description |
|---|---|---|
| `consent.max_confirmation_age_secs` | `300` (5 min) | PSD2 SCA compliance: max age of `user_confirmed_at` timestamp. Requests with older timestamps are rejected. |

Added to both `bdp-yapily` and `bdp-mock` in `resources/default.conf`
and `config.example.conf`. Wired into server binaries via `ConsentConfig`
struct with `#[serde(default)]`.

---

## Security Assessment

**Overall risk level: Low**

### Threat Summary

| ID | Threat | Likelihood | Impact | Status |
|---|---|---|---|---|
| T1 | TOCTOU race on status guard | Low | Low | Accepted (extension is idempotent) |
| T2 | Extending a non-Authorized consent | Medium | Low | Mitigated (status guard before feature check) |
| T3 | Consent ID enumeration | Medium | Low | Accepted (pre-existing; transport auth) |
| T4 | DoS via rapid extension calls | Low | Medium | Accepted (infrastructure rate limiting) |
| T5 | Information disclosure in error message | N/A | N/A | Eliminated by design (no `country_code` stored) |
| T6 | String matching heuristic misclass. | Low | Low | Reduced to secondary defense |
| T7 | Legacy consent fallback complexity | N/A | N/A | Simplified (`features: []` -> fast rejection) |
| T8 | `DomainError` exhaustiveness | Low | Low | Mitigated (no wildcard `_ =>` arms) |
| T9 | Feature flag set incorrectly at init | Low | Low | Mitigated (defense-in-depth via Yapily 400) |
| T10 | Malicious Yapily API response | Low | Low | Mitigated (TLS + typed deserialization) |
| T11 | Beta API instability | Medium | Medium | Accepted (isolated in `YapilyClient` wrapper) |
| T12 | `ConsentFeatureNotSupported` info leak | High | Low | Mitigated (low-sensitivity fields only) |

### Key Security Properties

- **No `country_code` stored in `YapilyProviderData`**: Feature flag
  replaces it, eliminating information disclosure risk.
- **Exhaustive match on `DomainError`**: No wildcard `_ =>` arm in
  `domain_error_to_status()`. Both new variants have explicit arms.
- **Fixed string in `ConsentTypeInvalid`**: Raw error text only in logs,
  not forwarded to gRPC callers.
- **No sensitive data in logs**: No consent_token, oauth_state, or
  yapily_user_uuid in tracing macros.
- **No new cryptographic algorithms**: Change does not touch any crypto
  crates.

---

## Legal and Compliance

**Overall compliance risk: Low**

### GDPR

- `ConsentFeature` enum is Internal/Metadata, not PII.
- Data minimization: feature flag is the minimum viable signal (replaces
  stored `country_code`).
- Right to erasure: `features` field is part of `ConsentRecord` and
  deleted with it.
- No DPIA required (non-identifying operational metadata).

### PSD2

- **SCA reconfirmation (L-1): Resolved.** `user_confirmed_at` is
  mandatory with configurable recency validation.
- **Legacy consent fallback (L-6): Eliminated.** Legacy consents get
  `features: []` and are rejected immediately by the orchestrator.
  No Yapily API call, no window for unintended attestation.
- **EU user routing (L-7): Substantially mitigated.** Feature discovery
  via `GetConsent` makes the constraint explicit and client-discoverable.

### Outstanding Action Items

- **L-2**: Obtain written confirmation from Yapily that the extend
  endpoint (beta) is covered by production API terms before production
  rollout.

### Licensing

No new external dependencies. Project license `GPL-3.0-only` unaffected.
No new cryptographic algorithms; no export control implications.

---

## Deployment

### Backward Compatibility

- **Wire format**: Additive proto field + enum + RPC; existing messages
  unchanged.
- **Configuration**: New key has compiled-in default; existing configs
  remain valid.
- **Data**: `features` uses `#[serde(default)]`; no migration required.
- **API consumers**: Existing RPCs unchanged; `GetConsent` gains features
  field (ignored by old clients).

### Resource Impact

- Memory/disk: ~50 bytes/record increase (features vector).
- CPU: Negligible (O(1) country_code check at init, feature check at
  extend).
- Network: +1 Yapily POST per extend (UK consents only).

### Rollback Plan

1. Revert commit, rebuild all workspace binaries.
2. `ConsentRecord.features` deserializes safely to `vec![]`.
3. `ExtendConsent` RPC becomes unregistered; clients receive `UNIMPLEMENTED`.
4. Proto `Consent.features` field (number 6) is ignored by old clients.
5. `consent.max_confirmation_age_secs` in operator config is silently
   ignored.

### Deployment Order

Single atomic deployment. No dependency between binaries.

---

## Observability

No metrics framework in use; observability is via `tracing` structured
logging.

| Level | Component | Message | When |
|---|---|---|---|
| INFO | `bdp_grpc::consent_service` | `"gRPC ExtendConsent"` | RPC invoked |
| WARN | `bdp_grpc::consent_service` | `"ExtendConsent failed"` | Domain error |
| INFO | `bdp_core::consent` | `"Extending consent"` | Orchestrator begins |
| WARN | `bdp_core::consent` | `"Cannot extend consent in current status"` | Status guard rejects |
| INFO | `bdp_core::consent` | `"Consent extended"` | Success |
| WARN | `bdp_yapily::client` | `"Yapily extend consent failed"` | API error |

No sensitive data (tokens, API keys, yapily_consent_id) in log lines.

---

## Implementation Summary

### Crate Dependency Graph (task-relevant subset)

```mermaid
graph BT
    GRPC["bdp-grpc<br/>(ConsentServiceGrpcApi)"] --> CORE["bdp-core<br/>(ConsentServiceOrchestrator)"]
    CORE --> INT["bdp-integration<br/>(ConsentRecord, ConsentFeature,<br/>ConsentIntegration, DomainError)"]
    GRPC --> INT
    YAP["bdp-yapily<br/>(YapilyIntegration)"] --> CORE
    YAP --> INT
    FAKE["bdp-mock<br/>(MockIntegration)"] --> CORE
    FAKE --> INT
    STORE["bdp-store<br/>(ConsentStoreKv)"] --> INT
    STORE --> KV["bdp-kv-store"]
    CLI["cli"] --> GRPC

    style INT fill:#f9f,stroke:#333
    style CORE fill:#bbf,stroke:#333
    style GRPC fill:#bfb,stroke:#333
    style YAP fill:#fbf,stroke:#333
    style FAKE fill:#fbf,stroke:#333
```

### Domain Type Relationships

```mermaid
classDiagram
    class ConsentFeature {
        <<enum>>
        Extension
    }

    class ConsentInitResult {
        +String consent_id
        +String authorization_url
        +Option~DateTime~ authorization_url_expires_at
        +Vec~ConsentFeature~ features
    }

    class ConsentRecord~D~ {
        +String consent_id
        +String bank_id
        +String installation_id
        +ConsentRecordStatus status
        +D provider_data
        +Vec~ConsentFeature~ features
        +DateTime created_at
        +DateTime updated_at
    }

    class ConsentInfo {
        +String consent_id
        +String bank_id
        +ConsentStatus status
        +Vec~ConsentFeature~ features
    }

    class ConsentExtendResult {
        +String consent_id
        +Option~DateTime~ reconfirm_by
    }

    class YapilyProviderData {
        +String yapily_user_uuid
        +Option~String~ yapily_consent_id
        +String institution_id
        +Option~DateTime~ reconfirm_by
        +Option~DateTime~ last_confirmed_at
    }

    class DomainError {
        <<enum>>
        NotSupported
        ConsentFeatureNotSupported
        ConsentNotFound
        InvalidConsentStatus
        InvalidRequest
        ...
    }

    ConsentInitResult --> ConsentFeature : features
    ConsentRecord --> ConsentFeature : features
    ConsentInfo --> ConsentFeature : features
    ConsentRecord --> YapilyProviderData : provider_data
```

### Phases

| Phase | Name | Crate(s) |
|---|---|---|
| 1 | Domain Foundation | `bdp-integration` |
| 2 | Proto Definitions | `bdp-grpc` (proto files) |
| 3 | Orchestrator | `bdp-core` |
| 4 | Provider Implementations | `bdp-mock`, `bdp-yapily` |
| 5 | gRPC Server Layer | `bdp-grpc` (Rust sources) |
| 6 | CLI | `cli` |

### Files Changed (30 files, +1385/-95)

| File | Change |
|---|---|
| `crates/bdp-integration/src/consent.rs` | `ConsentFeature` enum, `ConsentExtendResult`, `features` on `ConsentInitResult`/`ConsentRecord`/`ConsentInfo`, `extend_consent` on `ConsentOperations` |
| `crates/bdp-integration/src/integration/consent.rs` | `extend_consent` with default impl |
| `crates/bdp-integration/src/error.rs` | `NotSupported` and `ConsentFeatureNotSupported` variants |
| `crates/bdp-core/src/consent.rs` | `max_confirmation_age_secs`, `extend_consent` implementation, feature persistence in init, `record_to_consent_info` features propagation, 8 unit tests |
| `implementations/bdp-yapily/src/integration.rs` | Feature flag in `initialize`, `extend_consent` override, `YapilyProviderData` gains `reconfirm_by`/`last_confirmed_at` |
| `implementations/bdp-yapily/src/client.rs` | `extend_consent` method, `ConsentTypeInvalid` error, UUID parsing |
| `implementations/bdp-yapily/src/config.rs` | `ConsentConfig` struct |
| `implementations/bdp-yapily/src/bin/yapily-server.rs` | Config wiring for `max_confirmation_age_secs` |
| `implementations/bdp-yapily/resources/default.conf` | `consent.max_confirmation_age_secs` |
| `implementations/bdp-yapily/config.example.conf` | Documented config key |
| `implementations/bdp-mock/src/lib.rs` | `features: vec![]` in `initialize` |
| `implementations/bdp-mock/src/config.rs` | `ConsentConfig` struct |
| `implementations/bdp-mock/src/bin/mock-server.rs` | Config wiring |
| `implementations/bdp-mock/resources/default.conf` | `consent.max_confirmation_age_secs` |
| `implementations/bdp-mock/config.example.conf` | Documented config key |
| `crates/bdp-grpc/proto/.../consent.proto` | `ConsentFeature` enum, `features` field on `Consent` |
| `crates/bdp-grpc/proto/.../consent_service.proto` | `ExtendConsent` RPC + messages |
| `crates/bdp-grpc/proto/.../errors.proto` | `OperationNotSupportedError`, `ConsentFeatureNotSupportedError` |
| `crates/bdp-grpc/src/error.rs` | Error mappings for both new variants |
| `crates/bdp-grpc/src/consent_service.rs` | `extend_consent` handler, feature mapping |
| `cli/src/main.rs` | `Extend` subcommand, features display |
| `README.md` | ExtendConsent documentation |
| `docs/new-provider-guide.md` | Features field and extend_consent guidance |
| `docs/data-flow-and-classification.md` | Features data classification |

### Test Coverage

8 unit tests added in `crates/bdp-core/src/consent.rs`:

| Test | Validates |
|---|---|
| `test_extend_consent_feature_not_supported` | Feature-guard rejection |
| `test_extend_consent_wrong_status` | Status-guard rejection |
| `test_extend_consent_not_found` | Missing consent path |
| `test_extend_consent_user_confirmed_at_too_old` | PSD2 recency check |
| `test_extend_consent_user_confirmed_at_too_future` | Future tolerance |
| `test_extend_consent_default_impl_returns_not_supported` | Default trait impl |
| `test_extend_consent_happy_path` | Success path including store update |
| `test_extend_consent_overwrites_provider_consent_id` | Domain consent_id overwrite |

All 238 workspace tests pass. `cargo fmt`, `cargo clippy`, and
`cargo check` all clean.

---

## Review Report

**Verdict: PASS (84/84 checks)**

| Category | Pass | Total |
|---|---|---|
| Build verification | 4 | 4 |
| Code quality | 8 | 8 |
| Test coverage | 6 | 6 |
| Scope verification | 4 | 4 |
| Documentation | 9 | 9 |
| Security requirements | 25 | 25 |
| Proto definitions | 7 | 7 |
| Domain types | 8 | 8 |
| Config and documentation | 5 | 5 |
| CLI | 4 | 4 |
| DevOps requirements | 4 | 4 |
| **Total** | **84** | **84** |

### Issues Found and Resolved

Three blocking issues were found during review and fixed before final
approval:

1. **consent_id bug**: `ConsentExtendResult.consent_id` was set to
   Yapily's `application_user_id` instead of the domain consent_id.
   **Fix**: Orchestrator now overwrites `result.consent_id` after the
   provider returns.

2. **Zero test coverage**: No tests existed for `extend_consent`.
   **Fix**: 8 comprehensive unit tests added with mock infrastructure.

3. **Hardcoded config**: `max_confirmation_age_secs` was hardcoded as
   `300` in both server binaries instead of reading from config.
   **Fix**: Added `ConsentConfig` struct and wired config values into
   both server binaries.

---

## Design Revision History

### Revision 1

- **Trigger**: Legal L-1 (Blocking) -- PSD2 SCA attestation gap
- **Change**: Added `user_confirmed_at` parameter + recency validation

### Revision 2

- **Trigger**: Gate #1 -- provider-agnostic API + UK/EU handling
- **Change**: Added `DomainError::NotSupported`, default trait impl,
  `country_code` in `YapilyProviderData`

### Revision 3 (Implemented)

- **Trigger**: Gate #1 (continued) -- user design pivot to feature flags
- **Changes**: Added `ConsentFeature` enum + `features` field across
  stack, `ConsentFeatureNotSupported` error, feature-guarded extend in
  orchestrator, removed `country_code` from `YapilyProviderData`,
  simplified legacy handling
- **Rationale**: Encodes capability not reason; provider-agnostic;
  client-discoverable; extensible; eliminates L-6 risk

---

## References

- **Yapily API**: `POST /consents/{consentId}/extend` (beta, `x-beta: true`)
- **RFC-0001**: GetConsent Force Refresh
- **PSD2 RTS Article 10**: SCA reconfirmation requirements
- **UK OBIE**: Reconfirmation standards (~90-day cycle)
- **gRPC semantics**: `UNIMPLEMENTED` (provider-level) vs
  `FAILED_PRECONDITION` (consent-level)
- **Plaid**: No equivalent extension endpoint; update mode requires user
  interaction
