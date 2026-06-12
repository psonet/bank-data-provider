# Bank Identifier Identification

## Overview

Transactions carry a `bank_identifier` field that identifies the originating
financial institution. This field feeds into the SHA-256 content hash used
for snapshot diffing, commitment tree leaves, and attestation signatures.

Previously this field was called `bic` and was always empty (`""`) for all
providers. This document describes the new approach.

## What Changed

### Before

- `Transaction.bic: String` — always `String::new()` for Yapily and Plaid.
- The empty string was hashed into the content hash, producing valid but
  uninformative fingerprints.
- No bank identification was available to downstream consumers.

### After

- `Transaction.bank_identifier: String` — populated with a self-describing
  `{scheme}:{value}` format (e.g. `bic:NWBKGB2L`, `aba:021000021`).
- The scheme is determined per-deployment via provider config
  (`bank_identifier_scheme`).
- The value is resolved per-account by each provider implementation.
- A `ProcessingVersion` on each consent controls hash behavior:
  - **V0** (legacy consents): `bank_identifier` remains `""`. Content hash
    unchanged.
  - **V1** (new consents): `bank_identifier` is `{scheme}:{value}`. Content
    hash includes the identifier.

## Processing Version

Each `ConsentRecord` carries a `processing_version` field that controls all
behavioral changes in the sync pipeline. Old consents (created before this
change) deserialize as V0 via `serde(default)`. New consents receive the
current version at initialization.

- **V0**: Empty bank identifier. Identical content hashes to the pre-change
  behavior. No migration needed.
- **V1**: Bank identifier populated per-account. Content hash includes the
  `{scheme}:{value}` string.

V0 and V1 consents coexist indefinitely. There is no migration path from V0
to V1 — old consents retain V0 behavior for their lifetime.

### Bincode Compatibility

`ConsentRecord` is serialized with bincode (positional, not self-describing).
The `processing_version` and `bank_identifier_scheme` fields are appended
**at the end** of the struct to preserve backward compatibility. A fallback
deserializer in `ConsentStoreKv` detects old records (bincode EOF), deserializes
using the legacy layout, fills defaults (V0, None), and re-saves in the new
format. The migration log appears once per consent:

```
INFO bdp_store::consent: Migrated legacy consent record to current layout (processing_version=V0) consent_id=...
```

## Bank Identifier Scheme

The scheme identifies which national or international bank code system is
used. It is configured per-deployment in the provider config and stored on
each consent at initialization time.

### Supported Schemes

| Value   | System                              | Region              | Format          |
|---------|-------------------------------------|---------------------|-----------------|
| `bic`   | SWIFT/BIC (ISO 9362)                | EU/UK/SEPA/intl     | 8-11 chars      |
| `aba`   | ABA routing number                  | US (FedWire/ACH)    | 9 digits        |
| `aubsb` | Bank State Branch                   | Australia           | 6 digits        |
| `cacpa` | CPA routing number                  | Canada              | 9 digits        |
| `cnaps` | National Advanced Payment System    | China               | 12 digits       |
| `hkncc` | Bank code                           | Hong Kong           | 3 digits        |
| `infsc` | IFSC code                           | India               | 11 alphanumeric |
| `jpzgn` | Zengin clearing code                | Japan               | 7 digits        |
| `nzncc` | National clearing code              | New Zealand         | 6 digits        |
| `rucbc` | Central Bank ID code                | Russia              | 9 digits        |
| `sgibg` | IBG sort code                       | Singapore           | 7 digits        |
| `zancc` | National clearing code              | South Africa        | 6 digits        |
| `twncc` | National clearing code              | Taiwan              | 7 digits        |
| `clabe` | CLABE                               | Mexico              | 18 digits       |
| `cbu`   | CBU (Clave Bancaria Uniforme)       | Argentina           | 22 digits       |
| `dbc`   | Domestic bank code (from IBAN BBAN) | IBAN countries       | `CC:bank_id`    |

Countries that support IBAN/BIC (EU, UK, Middle East, etc.) can use the `dbc`
scheme (derived from the IBAN's BBAN segment) or the `bic` scheme.
Countries without IBAN use their national clearing code.

### Provider Defaults

| Provider | Default Scheme | Source                                  |
|----------|---------------|-----------------------------------------|
| Yapily   | `dbc`         | `resources/default.conf`                |
| Plaid    | `aba`         | Derived from `jurisdiction` in `resources/default.conf` |
| Mock     | `bic`         | Hardcoded                               |

Operators override the jurisdiction in their config file if deploying in a
non-default region (e.g. Plaid with `jurisdiction = "EU"` or `jurisdiction = "GB"`
for European deployment).

## Resolution Flow

### Per-Account Resolution

The bank identifier is resolved once per sync session, before the pagination
loop begins. The orchestrator calls `get_bank_identifier(consent_id, account_id)`
which:

1. Loads the consent record.
2. Reads `bank_identifier_scheme` — if `None` (legacy), returns `None`.
3. Calls `ConsentIntegration::resolve_bank_identifier(provider_data, bank_id, account_id)`.
4. Combines scheme + value into `BankIdentifier { scheme, value }`.

The resolved identifier is passed through `LoadingOptions` to every pipeline
stage.

### Yapily

Uses the `dbc` (Domestic Bank Code) scheme. The identifier value is derived
directly from the account's IBAN, not from the institution mapping.

1. `list_accounts` filters out accounts without a valid IBAN or where the
   BBAN bank identifier cannot be extracted. A warning is logged for each
   skipped account.
2. `resolve_bank_identifier` receives the consent token from provider data.
3. Calls `YapilyClient::get_account(account_id, consent_token)` to load the
   specific account from the Yapily API.
4. Extracts the IBAN from account identifications.
5. Parses the IBAN using the `iban` crate to extract `country_code` and
   `bban.bank_identifier()`.
6. Returns `"{country_code}:{bank_identifier}"` (e.g. `"GB:NWBK"`).

### Plaid

Plaid supports two schemes based on jurisdiction:

**For US deployments** (`jurisdiction = "US"`, scheme `aba`):

1. `list_accounts` calls `/auth/get` and filters out accounts that lack an
   entry in `numbers.ach[]` (e.g. credit-card accounts). A warning is logged
   for each skipped account.
2. `resolve_bank_identifier` calls `/auth/get` and looks up the account in
   `numbers.ach[]` by `account_id`.
3. Extracts the `routing` number and returns it (e.g. `"021000021"`).

**For GB/EU deployments** (`jurisdiction = "GB"`, `"EU"`, or an EU country code; scheme `dbc`):

1. `list_accounts` calls `/auth/get` and filters out accounts that lack an
   entry in `numbers.international[]` or have an unparseable IBAN.
   A warning is logged for each skipped account.
2. `resolve_bank_identifier` calls `/auth/get`, looks up the account in
   `numbers.international[]` by `account_id`, and extracts the `iban`.
3. Parses the IBAN using the `iban` crate to extract `country_code` and
   `bban.bank_identifier()`.
4. Returns `"{country_code}:{bank_identifier}"` (e.g. `"DE:10010010"`).

**Implementation notes:**

- Both `list_accounts` and `resolve_bank_identifier` call `/auth/get` adhoc
  at sync time — no caching across sessions or persistence to `PlaidProviderData`.
- Accounts without a usable number are silently filtered at `list_accounts`;
  if an account somehow passes filtering but lacks a number at resolution time,
  `resolve_bank_identifier` returns `None` and the orchestrator emits an empty
  `bank_identifier` (same as V0 legacy behavior).
- The bank identifier scheme is derived from `jurisdiction` at startup and
  validated per `PlaidConfig::validate()` — misconfigured jurisdictions
  cause a startup panic.

### Mock

The mock provider uses a deterministic BIC generated per consent+account pair
during data generation (seeded from `consent_id + account_id`). The BIC is
stored in the database with each transaction record and used directly during
transaction loading — it does not go through the `resolve_bank_identifier`
pipeline.

## Wire Format

The bank identifier is serialized as a single string in `{scheme}:{value}`
format:

- `dbc:GB:NWBK` — Domestic bank code for NatWest UK (from IBAN BBAN)
- `bic:NWBKGB2L` — SWIFT/BIC for NatWest UK
- `aba:021000021` — ABA routing for JPMorgan Chase
- `infsc:SBIN0001234` — IFSC for State Bank of India

This format is used in:

- `Transaction.bank_identifier` domain field
- Proto `string bank_identifier = 6` (tag 6, renamed from `bic`)
- Content hash computation (SHA-256 input)
- CLI transaction list table (`BANK_ID` column)

## Content Hash Impact

The content hash is computed in `Transaction::new()` and includes
`bank_identifier` at position 2 (after `id`, before `name`):

```
SHA-256(id || bank_identifier || name || status || currency || base || atto || initiation_date || settlement_date || is_spending)
```

- **V0 consents**: `bank_identifier = ""` — hash unchanged from pre-change behavior.
- **V1 consents**: `bank_identifier = "{scheme}:{value}"` — different hash.

Since V0 and V1 never mix (version is per-consent, immutable), there is no
hash collision risk.

## Proto Compatibility

The proto field `string bic = 6` was renamed to `string bank_identifier = 6`.
Tag number is preserved — proto3 wire format uses tag numbers, not field
names. Old clients reading the renamed field see the same bytes. New clients
see the `{scheme}:{value}` content.

The consent proto gained an optional field:

```protobuf
optional string bank_identifier_scheme = 11;
```

## Configuration

### Yapily (`resources/default.conf`)

```hocon
bank_identifier_scheme = "dbc"
```

### Plaid (`resources/default.conf`)

```hocon
jurisdiction = "US"
```

The scheme (`aba` or `dbc`) is automatically derived from `jurisdiction`:
- `jurisdiction = "US"` → scheme `aba` (resolved from Plaid `/auth/get numbers.ach[].routing`)
- `jurisdiction = "GB"` or `"EU"` or an EU country code → scheme `dbc` (resolved from `/auth/get numbers.international[].iban`)

### Mock

Hardcoded to `bic`. Not configurable.

## Logging

### Consent Migration

```
INFO bdp_store::consent: Migrated legacy consent record to current layout (processing_version=V0) consent_id=019d4fc8-...
```

### Transaction Sync Context

```
INFO bdp_core::transaction: Transaction sync context resolved consent_id=... account_id=... processing_version=v1 bank_identifier=Some(BankIdentifier { scheme: Dbc, value: "GB:NWBK" })
```

### Yapily Domestic Bank Code Resolution

```
INFO bdp_yapily::integration: Resolved domestic bank code from IBAN account_id=... iban=GB29NWBK60161331926819 country_code=GB bank_identifier=NWBK
```

### Yapily Account Filtering

```
WARN bdp_yapily::integration: Skipping account without IBAN or extractable bank identifier account_id=...
```

### Plaid Account Filtering (US/ABA)

```
WARN bdp_plaid::integration: Skipping account without ACH routing number account_id=...
```

### Plaid Account Filtering (EU/IBAN)

```
WARN bdp_plaid::integration: Skipping account without parseable IBAN account_id=...
```

### Plaid Bank Identifier Resolution

```
INFO bdp_plaid::integration: Resolved bank identifier from Plaid /auth/get account_id=... scheme=aba value=021000021
INFO bdp_plaid::integration: Resolved bank identifier from Plaid /auth/get account_id=... scheme=dbc country_code=DE bank_identifier=10010010
```
