# bdp-plaid

Plaid bank aggregator implementation for the bank data provider service.
Implements the `ConsentIntegration`, `AccountIntegration`, and
`TransactionSyncIntegration` traits from `bdp-integration` as a
**Path B (native sync)** provider per RFC-0002.

## Architecture

```mermaid
graph TD
    GRPC["gRPC Transport<br/><i>bdp-grpc</i>"]
    PI["PlaidIntegration<br/><i>bdp-plaid</i>"]
    COMMIT["TransactionSyncCommitment<br/><i>bdp-sync-commitment-verkle</i>"]
    PROVER["TransactionSyncProver<br/><i>bdp-sync-prover</i>"]
    FINGERPRINT["TransactionSyncFingerprinter<br/><i>bdp-sync-fingerprint</i>"]
    STORES["Domain Store Adapters<br/><i>bdp-store</i>"]
    KV["KvStore trait<br/><i>bdp-kv-store</i>"]
    FS["Fingerprint Service<br/><i>cross-provider dedup</i>"]
    API["Plaid REST API"]
    WH["Webhook Handler<br/><i>ES256 JWT</i>"]

    GRPC --> PROVER
    PROVER --> FINGERPRINT
    FINGERPRINT --> COMMIT
    FINGERPRINT --> FS
    COMMIT --> PI
    PI --> STORES
    PI --> API
    WH --> API
    WH --> STORES
    STORES --> KV
```

Path B pipeline (no `TransactionSyncAdapter`, no `SnapshotStore`):

```text
PlaidIntegration (TransactionSyncIntegration)
  -> TransactionSyncCommitment (Verkle tree KZG proofs)
    -> TransactionSyncFingerprinter (deduplication fingerprint per claimed record)
      -> TransactionSyncProver (Ed25519 signing + TEE attestation)
      -> TransactionSyncOrchestrator (consent resolution, pagination)
```

## Key Components

- **API client** generated from the Plaid OpenAPI specification via
  `progenitor` at build time
- **PlaidIntegration** implementing `ConsentIntegration`,
  `AccountIntegration`, and `TransactionSyncIntegration`
- **PlaidCallbackHandler** for Plaid Hosted Link redirect callbacks
  (`GET /callback/{consent_id}`) with per-consent routing for safe
  concurrent consent flows
- **PlaidWebhookHandler** for ES256 JWT-verified Plaid webhooks
- **Compact binary cursors** — the Teller and Yapily layout (scope hash,
  window end, sequence, day, HMAC-SHA256), base58-encoded; the Plaid cursor
  stays in the account's sealed `plaid_sync` state (RFC-0020)
- **Server binary** with HOCON configuration and CLI flags

## Accounts and bank identifiers

Link offers, and `list_accounts` lists, deposit accounts and cards: Plaid
`depository` accounts of subtype `checking`, `savings`, `cash management`,
`prepaid` or `paypal`, and `credit` accounts of subtype `credit card` or
`paypal`. Health-savings (`hsa`) and benefit (`ebt`) accounts are left out on
purpose, as are loans and investments; one a bank's OAuth screen shares anyway
is skipped with a warning.

Link is created with `products = ["transactions"]` and
`required_if_supported_products = ["auth"]`: an institution with Auth is asked
for account numbers in its OAuth flow, and one without (a card issuer) can
still be linked. `auth` is not in `products`, because that would make Link
offer only the accounts Auth covers.

Each account's bank identifier (`resolve_bank_identifier`) is the real one
wherever Plaid can read it, and Plaid's own institution id where it cannot:

| Account | Institution supports Auth | Identifier |
|---|---|---|
| checking, savings, cash management | yes | routing number (`aba`) or IBAN bank code (`dbc`); the sync **fails** if the user withheld the numbers (`ACCESS_NOT_GRANTED`) or Auth has none — recovering the consent asks for them again |
| prepaid | yes | the numbers where Auth has them, else `plaid:<institution_id>` |
| any of the above | no | `plaid:<institution_id>` |
| credit card, PayPal | — | `plaid:<institution_id>` |

A transient failure of any Plaid call fails the sync rather than fall back,
so an account's identifier does not change with an outage. An account keeps
the identifier it first resolved to: a prepaid account whose numbers appear
later, or a deposit account whose institution later loses Auth, keeps
fingerprinting its records as before. `plaid:` is not a
bank code: another provider names the same bank differently, so a fingerprint
built on it deduplicates only against other Plaid deployments, and Plaid can
give one bank several institution ids (an OAuth migration, separate login
portals).

Re-authorization (`recover`) asks for `auth` again only where the Item's
institution supports it (`/item/get` `products` or `available_products`).

## Build

The build script (`build.rs`) reads the Plaid OpenAPI specification and
generates a typed Rust client using `progenitor`. Generated code is placed
in `OUT_DIR` and included at compile time.

## Tools

### `plaid-institutions`

CLI that generates a HOCON catalog of Plaid-supported financial institutions
from the live `/institutions/get` API. It paginates the full list for the
requested country codes, keeps only institutions that support **all** requested
products (default `auth`, `transactions`, `transactions_refresh`, applied as
Plaid's server-side product filter) and that carry at least one **valid ABA
routing number** (9 digits, mod-10 checksum), enriches each record with a
**brand name** from Plaid's institution coverage CSV, and emits one compact
record per survivor — the catalog the BDP can serve as its list of supported FIs.

It shares its record model, override merge, HOCON formatting, and common CLI
flags (`--client-id`, `--secret`, `--base-url`, `--override`, `--output`) with
`yapily-institutions` via the `bdp-institution-catalog` crate.

```sh
cargo run -p bdp-plaid --bin plaid-institutions -- \
    --client-id YOUR_CLIENT_ID --secret YOUR_SECRET \
    --env production --country US --output resources/institutions.conf
```

Each record uses short keys: `iid` (institution_id), `c` (country codes),
`name` (official name), optional `brand` (brand name), and `gids` (global bank
identifiers in canonical `scheme:value` form). `brand` is omitted when unknown,
so records share one schema with or without it:

```hocon
institutions = [
  {iid:"ins_127254",c:["US"],name:"Newton Federal Bank",brand:"Newton Federal Bank",gids:["aba:261170371"]}
  {iid:"ins_3",c:["US"],name:"Chase",gids:["aba:021000021"]}
]
```

**Brand names / coverage CSV.** By default the tool downloads Plaid's
institution coverage CSV for the requested countries — US
(`https://plaid.com/documents/us_institution_coverage.csv`) and/or Europe
(`https://plaid.com/documents/eu_institution_coverage.csv`,
see <https://plaid.com/docs/institutions/europe/>) — and maps `brand` by
institution id (US `name` column, Europe `brand_name` column). Because `brand`
is optional, a failed download only warns. Use `--coverage-csv FILE`
(repeatable) to supply local CSVs instead, or `--no-coverage` to skip it.

When no coverage brand is available, `brand` is **derived from the institution
name**: the segment before the first ` - ` (the `Brand - Region` convention)
with legal-entity suffixes stripped (`plc`, `S.A.`, `GmbH`, …). It is omitted
when the result equals `name`.

**Override CSV (`--override`).** A CSV keyed by institution id (`iid`, or
`institution_id`) whose columns map to record fields (`c`, `name`, `brand`,
`gids`). Any recognized column with a non-empty cell **replaces** the
API-derived value; unrecognized columns are ignored, so the file may carry
helper columns. Multi-value fields (`c`, `gids`) are `;`-separated. The
"must have a gid" filter runs **after** the merge, so an override that supplies
`gids` rescues a record the API left without one — e.g. giving a Plaid **EU**
institution (no ABA) a `bic:` gid so it appears in the catalog:

```csv
iid,brand,gids
ins_122874,Banque Populaire,bic:CCBPFRPPDJN
```

**Country groups.** `--country` accepts ISO 3166-1 alpha-2 codes plus two group
aliases: `EU` (expands to Plaid's European coverage set — IE, FR, ES, NL, DE,
IT, PL, DK, NO, SE, EE, LT, LV, PT, BE, AT, FI) and `UK` (→ `GB`). Since Plaid
exposes no ABA/BIC for EU institutions, `--country EU` yields an empty catalog
plus a full `--dropped-output` CSV to fill with BICs and feed back via
`--override`.

Flags: `--env` (`sandbox`/`development`/`production`, default `production`),
`--base-url` (explicit URL, overrides `--env`), `--country` (repeatable,
default `US`; accepts `EU`/`UK` groups), `--product` (repeatable, default `auth transactions
transactions_refresh`; pass `--product ""` to disable product filtering),
`--coverage-csv` (repeatable local CSV, overrides auto-download),
`--no-coverage` (skip brand enrichment), `--override` (repeatable override CSV),
`--dropped-output` (write no-gid institutions as an override-ready CSV),
`--page-size` (1..=500, default 500), `--output` (omit to write to stdout).

## Cursor Design

`PlaidDateRangeFilter` issues the 48-byte cursor the Teller and Yapily
adapters use (`bdp_sync_adapter::cursor::PlaidCursor`): scope hash, window
end, sequence and worldwide day under the enclave-held cursor key. The
Plaid cursor no longer leaves the enclave: it is part of the account's
state in `plaid_sync`, stored under the client cursor that issued it
(RFC-0020).

A cursor of the earlier format, which carried the Plaid cursor, is refused
as invalid: an account synced with one starts again from a start date.

Full consent_id/account_id strings are NOT stored in the cursor — only
their hash. Scope validation recomputes the hash at the call site.

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `plaid_sync_pages_total` | — | `/transactions/sync` pages drained |
| `plaid_sync_mutation_restarts_total` | — | Drains restarted because the Item changed mid-pagination; a sync fails with `UNAVAILABLE` after three |
| `plaid_sync_changes_total` | `outcome` | What each finished sync did with the changes in the account's state: `released` (delivered as added or modified), `removed` (delivered as removed), `held` (settled after the window end and kept; one held over three syncs counts three times), `pre_start` (settled before the requested start, dropped), `already_delivered` (delivered by an earlier sync and seen again in a stream drained from its start, dropped) |

## Callback Design

Each consent gets a unique callback URL: `{base_url}/{consent_id}`. The
`consent_id` is embedded in the path when creating the Plaid link token,
and extracted via `PathParams` on redirect. This enables safe concurrent
consent flows — no `find_by` scans.

If the user selects an institution that is not in the BIC mapping, the
callback handler revokes the Plaid Item (`/item/remove`) and moves the
consent to `Error` status.

## Dependencies

| Dependency | Purpose |
|------------|---------|
| `bdp-integration` | Domain traits and types |
| `bdp-core` | Orchestration services |
| `bdp-grpc` | gRPC transport layer |
| `progenitor-client` | Generated API client runtime |
| `reqwest` | HTTP client for Plaid API |
| `sha2` / `hmac` | Cursor HMAC signing and webhook body hashing |
| `b58` | Base58 encoding for compact cursors |
| `p256` | ES256 JWT verification for webhooks |
| `hocon` / `clap` | Configuration and CLI |
