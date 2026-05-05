# Issue Summary: Plaid Bank Identifier Derivation

**Task:** feat-plaid-bank-identifier-derivation
**Type:** feat
**Branch:** feat/plaid-bank-identifier-derivation
**Date:** 2026-05-05
**Status:** Implemented

---

## Overview

Today the Plaid provider populates `Transaction.bank_identifier` via a
single config-level fallback: the BIC stored on `PlaidProviderData` (set
once at consent initialization from the institution-mapping key), or the
raw `bank_id` if the BIC is missing. ABA routing-number resolution from
Plaid's Auth product was documented as not yet implemented
(`resolve_bank_identifier` previously returned the consent-level BIC
or raw `bank_id`; see `docs/issues/feat/bank-identifier-identification.md`
for the updated flow).

This issue proposes per-account bank-identifier derivation for Plaid by
calling Plaid's **Auth** product (`/auth/get`) **adhoc** and reading
the account-level `numbers` (ABA routing for `aba`; IBAN for `dbc`).
The value Plaid returns is taken at face value — the institution-level
trust boundary is already enforced by the existing
`institution_mapping` (BIC ↔ Plaid `institution_id`) plus Plaid's own
authorization flow. Accounts that don't have a number of the active
scheme's type (e.g. a credit-card account in a US deployment with no
`numbers.ach` entry) are skipped with a warning, mirroring the Yapily
"skip accounts without an extractable bank identifier" pattern
(`bdp-yapily/src/integration.rs:1110-1121`).

No per-account derivation state is persisted in `PlaidProviderData`.
`/auth/get` is invoked at sync time only — the same model Yapily uses
(`get_account` is called inside `resolve_bank_identifier` once per
session, no caching). This brings Plaid up to functional parity with
Yapily's per-account `dbc` resolution and removes the previous
consent-level-BIC defaulting that emitted the same identifier for
every account on a consent.

## Goals

- Resolve `Transaction.bank_identifier` per-account for Plaid using a
  trusted Plaid response (`/auth/get`), not just the consent-level BIC
  derived from the user's bank selection.
- Keep account/auth data **out of the consent record**. All derivation
  happens adhoc at sync time; nothing new is persisted.
- Keep the same `BankIdentifierScheme`-based config model already used
  by Yapily and Plaid (no new top-level concepts).
- **Jurisdiction drives the scheme.** The deployment jurisdiction
  (`plaid.jurisdiction` — replacing the existing `country_code` field)
  is the single source of truth. It is expanded to a list of ISO
  country codes for Plaid's `/link/token/create` `country_codes`
  parameter, and it determines the scheme stamped on each consent:
  - `jurisdiction == "US"` → expands to `["US"]`, scheme `aba`
    (resolved from `numbers.ach[].routing`).
  - `jurisdiction == "GB"` → expands to `["GB"]`, scheme `dbc`.
  - `jurisdiction == "EU"` → expands to the full Plaid-supported EU
    country list (see below), scheme `dbc`.
  - `jurisdiction` set to an individual EU country code (`DE`, `FR`,
    etc.) → expands to that single code, scheme `dbc`.
  - any other value → rejected at startup.

  All `dbc` jurisdictions resolve via `numbers.international[].iban`
  using the same IBAN→BBAN logic Yapily uses. The existing
  `plaid.bank_identifier_scheme` config key is **removed** — there is
  now only one knob (`jurisdiction`), eliminating any possibility of
  scheme misconfiguration. The previously documented `bic` scheme
  path for Plaid is removed.
- Drop accounts that have no number of the active scheme's type
  (no `numbers.ach[]` entry under `aba`; no parseable
  `numbers.international[].iban` under `dbc`) with a warning per
  drop. They never enter the sync pipeline.
- **No fallbacks.** If `/auth/get` doesn't yield a usable value for
  an account, `resolve_bank_identifier` returns `None`. We do **not**
  fall back to the consent-level BIC or to the raw `bank_id` — those
  paths are removed by this issue.
- Preserve V0/V1 `ProcessingVersion` semantics: legacy consents continue
  to emit empty `bank_identifier`; new consents emit
  `{scheme}:{value}` exactly as they do today.

## Non-Goals

- No changes to `Transaction.bank_identifier` wire format, content-hash
  layout, or `ProcessingVersion` (V1 stays V1).
- No new bank identifier scheme. Schemes already supported by
  `BankIdentifierScheme` cover the Plaid Auth surface (ABA, BIC,
  IBAN-derived `dbc`, BACS sort code via `dbc`, etc.).
- No new persisted fields on `PlaidProviderData`. The existing
  `available_account_ids: Vec<String>` (account IDs only — opaque
  Plaid identifiers) is unchanged.
- No webhook trigger for re-deriving bank identifiers — derivation is
  pure-function-of-Plaid-state and runs on demand.
- Plaid Auth product enablement on the operator's Plaid dashboard is
  assumed; we do not auto-detect availability.
- **The upstream API contract is unchanged.** The
  `bank_id` parameter on `ConsentIntegration::initialize` (and the
  corresponding gRPC field clients send) continues to carry a **BIC**.
  The institution-mapping config keeps BIC as its map key for that
  reason. Renaming, replacing, or repurposing the `bank_id`
  parameter — for any jurisdiction, including US — is **out of
  scope** and would be a breaking change for existing clients.

## Background — Plaid Auth response shape

`POST /auth/get` returns an `accounts` array plus a `numbers` object
keyed by number type. Plaid populates only the sub-arrays relevant to
the institution's country. We use exactly two of them:

| Sub-array               | Used for     | Active when                                  | Fields read                |
|-------------------------|--------------|----------------------------------------------|----------------------------|
| `numbers.ach`           | `aba` scheme | `jurisdiction == "US"`                       | `account_id`, `routing`    |
| `numbers.international` | `dbc` scheme | `jurisdiction` is `"GB"`, `"EU"`, or an EU country code | `account_id`, `iban`       |

Other sub-arrays (`numbers.eft` for Canada, `numbers.bacs` for UK
domestic, `numbers.international[].bic`) are intentionally ignored:
Canada and BACS-only flows are out of scope, and BIC-as-bank-identifier
is dropped in favour of the IBAN-derived `dbc` value (consistent with
Yapily).

Each entry references an `account_id`, so per-account resolution is a
simple lookup keyed by `account_id` over the response.

#### Note on `aba` granularity

ABA routing numbers (RTNs) are stable **per account** but not
per-bank: large US institutions operate many RTNs (Chase has ~30,
Bank of America similar), typically one per state/region. Two
accounts at the same bank in different states therefore emit
different `bank_identifier` values (e.g. `aba:021000021` for a NY
Chase account, `aba:322271627` for a CA Chase account). This is
acceptable for our use case — content-hash stability is required
only per account, which RTNs satisfy. Downstream consumers needing
bank-level grouping must map RTN → institution themselves
(the Federal Reserve E-Payments Routing Directory is the canonical
free source).

## Proposed Solution

### Adhoc loading model

`/auth/get` is called **at sync time, not at callback time**, in two
provider entry points:

1. **`AccountIntegration::list_accounts`** — calls `/auth/get`, drops
   accounts that have no number of the active scheme's type (no
   `ach[]` entry for `aba`; no parseable IBAN under `international[]`
   for `dbc`), logs a warning per dropped account. Mirrors
   `bdp-yapily/src/integration.rs:1110-1121`.
2. **`ConsentIntegration::resolve_bank_identifier`** — calls
   `/auth/get`, finds the account by `account_id`, derives and returns
   the value for the active scheme. Mirrors
   `bdp-yapily/src/integration.rs:707-772`.

Both are once-per-sync-session calls. No caching across sessions; no
caching in `PlaidProviderData`. If duplicate calls within a single sync
session ever become a measured concern, a small in-memory TTL cache
keyed by `access_token` can be added later as a pure optimization
(deferred — out of scope here).

### Resolution flow

1. Extend `PlaidClient` with `auth_get(access_token, account_ids)` that
   wraps `POST /auth/get`, reusing the existing
   `post_with_retry` + error mapping (no new retry policy).
2. Derive the value for the active scheme directly from the response:

   | Scheme  | Source field                                                                                                         |
   |---------|----------------------------------------------------------------------------------------------------------------------|
   | `aba`   | `numbers.ach[].routing` matched on `account_id`                                                                      |
   | `dbc`   | `numbers.international[].iban` matched on `account_id`, parsed via the `iban` crate, formatted as `"{country}:{bank_identifier}"` (same logic Yapily uses) |

   No other schemes are supported by Plaid. Configuring any other
   jurisdiction is rejected at startup (see Config shape).

3. Whatever Plaid returns for the account is taken at face value —
   institution-level trust is already enforced by the existing
   `institution_mapping` (only listed BICs reach Plaid Link) and by
   Plaid's own authorization flow.

### Config shape

The deployment jurisdiction lives at `plaid.jurisdiction`, replacing
the existing `plaid.country_code` field. It is a single string that
serves three purposes:

1. **Plaid Link initialization** — expanded to a list of ISO 3166-1
   alpha-2 codes and passed as `country_codes` in the
   `/link/token/create` call inside `ConsentIntegration::initialize`
   (the existing call at `integration.rs:276`).
2. **Bank identifier scheme derivation** — the scheme stamped on the
   `ConsentRecord` at init time (`bank_identifier_scheme` field on
   `ConsentInitResult`) is derived from `jurisdiction`, not read from
   a separate config key.
3. **Startup validation** — rejects unsupported jurisdictions before
   any consent can be created.

The `plaid.country_code` and `plaid.bank_identifier_scheme` config
keys are **both removed** by this issue and replaced by
`plaid.jurisdiction`.

`InstitutionMappingEntry` is **unchanged** by this issue — it remains
`{ institution_id, name }`.

The **BIC remains the map key** regardless of jurisdiction — this is
part of the upstream API contract. Clients call
`ConsentIntegration::initialize` (and its gRPC equivalent) with
`bank_id` set to a BIC, which the integration uses to look up the
institution-mapping entry. Changing the key shape would break every
existing client. This holds even for US deployments, where the
emitted `Transaction.bank_identifier` uses the `aba` scheme but the
client-facing routing key is still the BIC. The BIC is **not** the
value emitted in transactions.

```hocon
# Pan-EU deployment
plaid {
    # Deployment jurisdiction. Drives Plaid Link country selection
    # and bank-identifier scheme derivation.
    # Accepted: "US", "GB", "EU", or any individual EU country code.
    jurisdiction = "EU"   # → expands to full EU list, scheme dbc

    institution_mapping {
        # Map key is the institution's BIC — used for upstream
        # bank_id lookup during consent initialization.
        "DEUTDEFF" {
            institution_id = "ins_3"
            name = "Deutsche Bank"
        }
    }
}

# Single-country EU deployment (tighter UX — no country picker in Link)
plaid {
    jurisdiction = "DE"   # → expands to ["DE"], scheme dbc
    # ...
}

# US deployment
plaid {
    jurisdiction = "US"   # → expands to ["US"], scheme aba

    institution_mapping {
        # Map key remains the BIC even for US deployments — that is
        # the bank_id upstream clients use to route consent requests.
        "CHASUS33" {
            institution_id = "ins_56"
            name = "Chase"
        }
    }
}
```

The previously proposed `bank_identifiers` per-institution allowlist
is **not** added — the institution-level allowlisting that already
exists via `institution_mapping` plus Plaid's authorization flow is
sufficient. The Plaid response is trusted at face value once the
institution is known.

#### Jurisdiction → countries → scheme mapping (validated at startup)

`PlaidConfig::validate()` is extended to compute and verify the
expansion + derived scheme, failing fast on unsupported jurisdictions
(matches the AR-1 / AR-2 "validate at boundary, fail fast at
startup" rule):

| `jurisdiction`                                                                                     | Plaid `country_codes` (expansion)                                                                       | Derived `bank_identifier_scheme` |
|----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------|----------------------------------|
| `"US"`                                                                                             | `["US"]`                                                                                                | `aba`                            |
| `"GB"`                                                                                             | `["GB"]`                                                                                                | `dbc`                            |
| `"EU"`                                                                                             | `["IE", "FR", "ES", "NL", "DE", "IT", "PL", "DK", "NO", "SE", "EE", "LT", "LV", "PT", "BE"]`            | `dbc`                            |
| any individual code from the EU list above                                                         | `[that code]`                                                                                           | `dbc`                            |
| any other value                                                                                    | —                                                                                                       | rejected at startup              |

The EU expansion mirrors Plaid Link's currently supported European
country codes (note: Plaid's EU set excludes GB; `"EU"` does **not**
include GB — operators serving both should configure two separate
deployments or extend this list intentionally). The list lives as a
single shared constant in `config.rs`, with a doc comment pointing at
Plaid's supported-countries page so it is updated when Plaid expands
coverage.

Two helper methods on `PlaidConfig` expose the expansion:

```rust
impl PlaidConfig {
    /// ISO country codes to pass to Plaid as `country_codes`.
    pub fn country_codes(&self) -> Vec<&'static str> { ... }

    /// Bank identifier scheme derived from `jurisdiction`.
    pub fn bank_identifier_scheme(&self) -> BankIdentifierScheme { ... }
}
```

`resources/default.conf` replaces `country_code = "US"` (and drops the
removed `bank_identifier_scheme = "aba"` line) with
`jurisdiction = "US"`.

### Provider data

**No changes to `PlaidProviderData`.** All existing fields remain;
nothing new is persisted. This is the explicit point of the adhoc
design — keep account/auth state out of the consent record.

### `resolve_bank_identifier`

The implementation follows the Yapily pattern: call Plaid, find the
account by `account_id`, derive the value, return it.

```rust
async fn resolve_bank_identifier(
    &self,
    provider_data: &PlaidProviderData,
    _bank_id: &str,
    account_id: &str,
) -> Result<Option<String>, DomainError> {
    let Some(access_token) = provider_data.access_token.as_deref() else {
        return Ok(None);
    };

    // Fetch /auth/get; map errors to ProviderError.
    let auth = self
        .client
        .auth_get(access_token, &[account_id.to_string()])
        .await
        .map_err(|e| {
            warn!(account_id, error = %e, "Plaid /auth/get failed during bank identifier resolution");
            plaid_to_domain(e)
        })?;

    // Derive the value for the active scheme. Returns None if the
    // account has no number of the expected type, or if the IBAN is
    // unparseable under dbc. The orchestrator then emits an empty
    // bank_identifier for this transaction — same as a V0 consent.
    Ok(self.pick_account_bank_identifier(&auth, account_id))
}
```

`pick_account_bank_identifier` returns `Some(value)` when an entry in
the active scheme's numbers sub-array (`numbers.ach[]` for `aba`,
`numbers.international[]` for `dbc`) references this `account_id` and
yields a usable value (raw `routing` for `aba`; parseable IBAN
producing a `"{country}:{bank_id}"` pair for `dbc`). Otherwise it
returns `None`.

### Account filtering

`AccountIntegration::list_accounts` is rewritten to call `/auth/get`
instead of (or in addition to) `/accounts/get`, then drops every
account that has no number of the active scheme's type — no
`numbers.ach[]` entry under `aba`, or no parseable
`numbers.international[].iban` under `dbc`. Typical examples: a
US-deployment credit-card account (no ACH numbers), or an EU
business loan account that Plaid surfaces without an IBAN.

Each dropped account emits a warning analogous to Yapily's
`"Skipping account without IBAN or extractable bank identifier"`.

If **all** accounts are dropped, `list_accounts` returns an empty
vector and the orchestrator surfaces the empty result the same way it
does today for any provider returning zero accounts. The consent
callback path is **not** changed by this issue.

## Affected Files (anticipated)

| File | Change | Description |
|---|---|---|
| `implementations/bdp-plaid/src/client.rs` | Modify | Add `auth_get`, `AuthGetResponse`, `Numbers*` types |
| `implementations/bdp-plaid/src/config.rs` | Modify | Replace `country_code: String` and `bank_identifier_scheme: BankIdentifierScheme` with `jurisdiction: String`; add `PlaidConfig::country_codes()` and `PlaidConfig::bank_identifier_scheme()` derived from `jurisdiction`; add `EU_COUNTRY_CODES` shared constant; extend `PlaidConfig::validate()` to reject unsupported jurisdictions; HOCON docs |
| `implementations/bdp-plaid/src/integration.rs` (init call sites) | Modify | Replace `&[&config.country_code]` with `&config.country_codes()` for the Plaid `/link/token/create` call; replace `config.bank_identifier_scheme` reads with `config.bank_identifier_scheme()` |
| `implementations/bdp-plaid/src/integration.rs` | Modify | Rewrite `resolve_bank_identifier` and `list_accounts` to call `/auth/get` adhoc; helper `pick_account_bank_identifier` (handles only `aba` and `dbc`) |
| `implementations/bdp-plaid/resources/default.conf` | Modify | Replace `country_code = "US"` with `jurisdiction = "US"`; drop `bank_identifier_scheme` line |
| `implementations/bdp-plaid/config.example.conf` | Modify | Update example with `jurisdiction = "..."` |
| `docs/issues/feat/bank-identifier-identification.md` | Modify | Update Plaid section to reflect per-account adhoc resolution |
| `docs/issues/feat/plaid-bank-identifier-derivation.md` | Create | This document |

`consent_callback_handler.rs` is **not** affected — the callback no
longer participates in bank-identifier derivation.

## Test Plan

| Layer | Coverage |
|---|---|
| `client.rs` (wiremock) | `auth_get` happy path; HTTP 4xx/5xx mapping; rate-limit retry; malformed `numbers` |
| `integration.rs::list_accounts` | All accounts have ACH/IBAN (none dropped); partial drop (e.g. mix of checking and credit-card accounts under `aba`, warnings emitted); zero accounts have a usable number (returns empty vec) |
| `integration.rs::resolve_bank_identifier` | Per-scheme picks (`aba` from `numbers.ach[].routing`; `dbc` from `numbers.international[].iban` parsed via `iban` crate); account not found in `/auth/get` response → `None`; ACH entry missing under `aba` → `None`; IBAN missing or unparseable under `dbc` → `None`; `/auth/get` 4xx/5xx → `ProviderError`; V0 consent (orchestrator emits empty) |
| `config.rs` | HOCON parse with `jurisdiction`; jurisdiction expansion (`"US"`→`["US"]`+`aba`; `"GB"`→`["GB"]`+`dbc`; `"EU"`→full 15-code list+`dbc`; `"DE"`→`["DE"]`+`dbc`; unsupported value panics at startup); legacy configs containing the removed `country_code` or `bank_identifier_scheme` keys fail to deserialize with a clear error |

## Security

| Threat | Severity | Mitigation |
|---|---|---|
| Plaid returns an account whose institution differs from the consent's mapped institution | Low | Plaid's authorization model binds the access_token to the institution the user authenticated with; a divergent account can only appear via Plaid bug or compromise. Existing `institution_mapping` already gates the institution at consent-init time |
| Account without a usable number sneaks into the sync pipeline | Low | Such accounts are dropped at `list_accounts` with `warn!`; orchestrator never sees them |
| `/auth/get` exposes full account/routing numbers and IBANs in responses | Medium | Adhoc model: numbers are matched in-process and discarded; only the matched scheme value (already public bank routing data) ever leaves the function. Nothing persisted to `PlaidProviderData` |
| Plaid Auth not enabled for the operator → 4xx on every sync | Low | Map to `DomainError::ProviderError` with an explicit "Plaid Auth product is not enabled" hint; log once at the first failure rather than spamming |
| Plaid Auth product activation cost (per-Item) | Operator cost — not a security threat | Plaid Auth bills primarily on first `/auth/get` call per Item (per consent), not per request. Subsequent `/auth/get` calls against the same Item within the billing period are typically free or negligible. The dominant cost is one-time activation per consent at first sync, regardless of how many sync sessions follow. Documented in operator config so deployments understand they are opting into Auth pricing |

## Open Questions

_All three questions were resolved during the implementation pipeline (Human Gate #1)._

1. Within a single sync session, `list_accounts` and
   `resolve_bank_identifier` both call `/auth/get` (1 call per
   account). Plaid Auth bills per-Item (one-time activation), not
   per-request, so duplicate calls within a session do **not**
   compound cost — this is a latency optimization, not a billing
   one. Should we add a per-session in-memory cache from day one?
   **Resolved: defer the cache, measure latency first. No caching added.**
2. Should `"EU"` include `GB` in its expansion, or stay strict to
   Plaid's "European Union" set as it does today?
   **Resolved: exclude GB. `"EU"` maps to the 15-code Plaid EU list
   only. Operators serving both regions use two separate deployments.**
3. Should we accept any ISO country code that Plaid Link supports
   (including ones we haven't paired with a scheme) and reject only
   at scheme-derivation time?
   **Resolved: no. The validated set is exactly `{"US", "GB", "EU"} ∪
   EU_COUNTRY_CODES` (15 codes). Other values panic at startup.
   Adding a new code is a one-line change in `config.rs` plus tests.**

## Acceptance Criteria

- [x] `PlaidClient::auth_get` implemented with wiremock tests covering
      success, error mapping, and retry.
- [x] `country_code` and `bank_identifier_scheme` config keys removed
      and replaced by a single `jurisdiction` key.
      `PlaidConfig::country_codes()` and
      `PlaidConfig::bank_identifier_scheme()` are derived from
      `jurisdiction`. `PlaidConfig::validate()` panics at startup on
      unsupported jurisdictions.
- [x] `pick_account_bank_identifier` supports only `aba` and `dbc`;
      any other derived scheme is unreachable due to startup
      validation and is treated as a panic in tests.
- [x] Jurisdiction expansion is verified: `"EU"` produces the full
      15-code EU list, single-code values produce a one-element list,
      `"GB"` and `"US"` work as documented.
- [x] `jurisdiction`-derived `country_codes` flow into Plaid
      `/link/token/create` (verified by an integration-mapping test
      asserting the values passed).
- [x] `InstitutionMappingEntry` shape is unchanged
      (`{ institution_id, name }`); BIC remains the map key.
- [x] `list_accounts` calls `/auth/get` adhoc, drops accounts that
      have no number of the active scheme's type (no `ach[]` for
      `aba`, no parseable `international[].iban` for `dbc`), logs a
      warning per dropped account.
- [x] `resolve_bank_identifier` calls `/auth/get` adhoc and returns
      the per-account derived value, or `None` if the account has no
      usable number. No fallback to consent-level BIC or `bank_id`.
- [x] No new persisted fields on `PlaidProviderData`; bincode layout
      unchanged.
- [x] V0 consents continue to emit empty `bank_identifier` (no
      content-hash change). _(Verified via surrogate test pinning
      `ProcessingVersion::current() == V1`. The V0 emission path lives
      in `bdp-core` and is exercised by `bdp-core` regression tests;
      see QA concern #5 in the QA assessment.)_
- [x] Documentation updated:
      `docs/issues/feat/bank-identifier-identification.md` Plaid
      section reflects per-account adhoc resolution and the
      `auth_get`-driven flow.
- [x] All existing Plaid tests pass; new tests cover the matrix above.
      (188 tests passed.)

## References

- `docs/issues/feat/bank-identifier-identification.md` — current bank
  identifier model and Plaid section to update.
- `implementations/bdp-plaid/src/integration.rs` (`resolve_bank_identifier`) —
  per-account adhoc `/auth/get` resolution.
- `implementations/bdp-plaid/src/integration.rs` (`list_accounts`) —
  account listing path with `/auth/get`-based filtering.
- `implementations/bdp-yapily/src/integration.rs:707-772, 1110-1121` —
  reference pattern for per-account adhoc resolution + filter-with-warning.
- `crates/bdp-integration/src/bank_identifier.rs` — `BankIdentifier`
  and `BankIdentifierScheme` (no changes needed).
- `ai-rules/principles/api-resilience-principles.md` (AR-1, AR-2) —
  input validation and fail-fast at startup boundaries.
