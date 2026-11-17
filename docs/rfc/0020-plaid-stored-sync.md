# RFC-0020: Stored Plaid Sync — Drain the Item, Serve the Window

- **Status**: Draft
- **Created**: 2026-11-17
- **Depends on**: RFC-0002 (delta sync response), RFC-0010 (store envelope),
  RFC-0012 (state continuity, versioned writes), RFC-0014 (erasure and key
  rotation), RFC-0019 (settlement day: the window and the cursor's day)
- **Revises**: RFC-0002 — Plaid stops passing its own change log through and
  becomes a windowed provider like Teller and Yapily; the data
  classification rule that no transaction data is persisted

## Problem Statement

A sync answers one window: the transactions of one account settled in
`[start, end_timestamp]` (RFC-0019), as changes against the previous sync.
Plaid's `/transactions/sync` does not fit that shape:

1. **The change log has no dates.** A sync page lists `added`, `modified` and
   `removed` in ascending last-modified order, with no date parameter. What
   settled after `end_timestamp` arrives mixed with what the window needs,
   and nothing settled after the end may be delivered or claimed (RFC-0019
   B4).
2. **Only the last cursor is durable.** A cursor issued with
   `has_more = true` is answered with
   `TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION` once the Item is updated.
   The provider cannot stop at the window end and resume there; every sync
   reads to the end of the log.
3. **The provider keeps no record of what it read.** Everything past the
   window end must be remembered until a later window covers it. The
   provider first parked the Plaid cursor before post-end entries by
   re-calling Plaid with a smaller page, then switched to holding the ids of
   post-end transactions in `snapshots` and re-fetching them with
   `/transactions/get` (`PlaidDateRangeFilter`). Each step closed cases the
   previous one missed, at the cost of a second endpoint, a second failure
   path and special cases in the cursor payload (`!end:`). The underlying
   problem stays: each sync has to rebuild the window from a log that is not
   ordered by the window's dimension.
4. **Every account reads the same log.** Plaid's cursor belongs to the Item
   (one consent), the provider's cursor chain to one account. An Item with
   N accounts is drained N times per day, each sync discards the other
   accounts' changes, and each chain carries its own copy of the Plaid
   cursor.

## Requirements

- **R1.** No change to the gRPC API. A submitter sends the same requests,
  reads the same changes and commitment, and follows the same cursor rules
  (RFC-0002, RFC-0019 B1–B5).
- **R2.** Nothing settled after `end_timestamp` is delivered or claimed, and
  every transaction settled inside a window is delivered by the sync that
  covers it or by a later one.
- **R3.** Every Plaid change is applied once to the stored state, and only a
  `has_more = false` cursor is stored.
- **R4.** What is stored is the minimum a sync needs: no raw provider
  payload, sealed under the store envelope (RFC-0010), bounded in time,
  erased with the consent (RFC-0014).
- **R5.** Losing stored state costs a fresh drain from Plaid, never a wrong
  or missing delivery.

## Non-Goals

- Teller and Yapily. They already serve windows and keep working as they
  do.
- Ingesting on Plaid webhooks (`SYNC_UPDATES_AVAILABLE`). Ingest runs on a
  sync request; a webhook trigger can be added later without changing what
  is stored.
- Report data. The record leaves room for it (see "What is stored") but
  this RFC does not specify it.
- Changing the content hash, the leaf values or the gRPC `Transaction`.
- Moving fingerprinting to the client-blinded path. The stored record keeps
  what that path needs (see "Fingerprinting from stored data"); the move is
  a separate change.

## Design

### Two phases

A Plaid sync becomes two steps inside one `ListTransactions` call:

1. **Ingest, per Item.** Drain `/transactions/sync` from the stored Plaid
   cursor to `has_more = false`, apply the changes to the Item's stored
   transactions and store the new cursor with them in one write.
2. **Serve, per account.** Read the account's stored transactions that
   settled inside the request's window and hand them to the
   `TransactionSyncAdapter`, which diffs them against the previous snapshot
   exactly as it does for Teller and Yapily.

The Plaid binary's pipeline becomes the windowed one:

```text
PlaidStoredSource ─► TransactionSyncAdapter ─► TransactionSyncCommitment ─► … ─► TransactionSyncProver ─► orchestrator
  (ingest + window)    (snapshot diff)
```

`PlaidDateRangeFilter`, its held-id set and the `/transactions/get` re-fetch
go away. A transaction that settled after `end_timestamp` stays in the store
and is read by the first window that covers it.

### Ingest

Ingest runs on the first page of a sync, after the incoming cursor has been
authenticated and its scope and day checked (RFC-0019 B3), so a refused
request reaches neither Plaid nor the store.

```text
(record, version) ← load(consent)                 absent → initial cursor, empty set
repeat (bounded):
    cursor ← record.plaid_cursor; pages ← []
    loop:
        page ← /transactions/sync(cursor)
        on TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION: restart from record.plaid_cursor
        pages += page; cursor ← page.next_cursor
        until page.has_more = false
    if no page carries a change: done (no write)
    apply pages in order: added → insert, modified → replace, removed → delete
    prune (see "Retention")
    put_if_version(record with cursor, version)
        ok       → done
        conflict → (record, version) ← load(consent); repeat
```

- The record holds every account of the Item, so one drain serves all of
  them, and a later sync of another account usually finds an empty page.
- The changes are applied in Plaid's order, so a transaction added and then
  removed within one drain ends absent.
- A last page Plaid reports as `NOT_READY`, or with an empty cursor, is
  `TemporarilyUnavailable`, and `ITEM_LOGIN_REQUIRED` is
  `ReauthorizationRequired`, as today.
- Running out of restarts or write attempts is `TemporarilyUnavailable`.
  Nothing is written, so the next request starts from the last stored
  cursor.

Each Plaid transaction is mapped once, at ingest, by the existing
`plaid_transaction_to_domain`. The derived fields are stored and the raw
response is dropped.

### Serve

`PlaidStoredSource` implements `TransactionIntegration::load_batch`:

- **Window start:** `start_timestamp` on a first sync (RFC-0019 B2: exactly
  24 hours). After that, the cursor's oldest mutable transaction, or its end
  when there is none: the rule Yapily and Teller already use.
- **Selection:** the account's stored transactions settled in
  `[start, end_timestamp]`, with the account's bank identifier stamped on
  each. The orchestrator already resolves it once per request.
- **Pages:** the selection is taken on the first page and carried in the
  batch info, so a concurrent ingest cannot shift transactions between
  pages, and no per-session state lives in the source.

The adapter then emits `Added` and `Modified` per page and `Removed` after
the last page, for a mutable snapshot entry that is no longer selected.
Plaid's removals therefore reach the submitter through the diff: ingest
deletes the transaction and the next window no longer selects it.

### The cursor

The cursor becomes the windowed providers' `CursorState`: 48 bytes with
scope hash, oldest mutable transaction, window end, sequence and worldwide
day, under the enclave-held cursor key (RFC-0019 B3). It uses a new
`CursorDomain` whose labels differ from the current Plaid cursor's, so a
cursor of either format never verifies as the other.

The Plaid cursor no longer leaves the enclave. The snapshot and the tree
state stay keyed by the outgoing cursor, as for every provider.

### Mutability

- A pending transaction is mutable.
- A posted one stays mutable until it settled more than
  `plaid.immutable_after_days` before `end_timestamp`, as Yapily's age
  cutoff does.
- An immutable transaction leaves the snapshot when it falls out of the
  window, without a `Removed`.

Plaid can still change a posted transaction after the cutoff. Ingest
updates the store, but the change is not delivered, as for Yapily. See
"Threats and residuals".

### What is stored

One record per Item, in a new namespace `provider_sync`, under a key that
starts with the consent id:

```text
ItemSyncRecord {
    plaid_cursor: String,                         // has_more = false only
    accounts: Map<account_id, Map<transaction_id, StoredTransaction>>,
}

StoredTransaction {
    // Canonical part: what the diff, the commitment and the fingerprint use.
    status:           Pending | Posted,
    amount:           { currency, base, atto },
    settlement_secs:  i64,
    is_spending:      bool,
    // Descriptive part: returned to the submitter and covered by the content hash.
    name:             String,
    initiation_secs:  Option<i64>,
}
```

- Not stored: the bank identifier, which belongs to the account and is
  stamped when served, and anything else from Plaid's response: merchant,
  location, counterparties, categories, payment metadata.
- `is_spending` is stored as derived at ingest. The category it is derived
  from is not.
- A `Transaction` rebuilt from a `StoredTransaction` and the account's bank
  identifier is identical to the one mapped from Plaid, so its content hash
  and its leaf are unchanged.
- Report data, when it comes, gets its own namespace keyed by transaction
  id. It stays outside the sync path and outside the content hash, so
  adding it changes no proof.

### Retention

Ingest drops every stored transaction that settled before
`now − (commitment.retention_days + plaid.immutable_after_days)`:

- A cursor older than `retention_days` has lost its snapshot and tree
  state, so no live cursor reads that far back.
- A window starts at most `immutable_after_days` before its cursor's end.

An Item's first drain returns the history the Item was linked with. Ingest
prunes it to the same bound before the first write.

### Sealing and erasure

- `provider_sync` uses the `epoch` envelope, with a TTL of
  `commitment.retention_days`, like `snapshots` and `sync_state`.
- Every committed ingest rewrites the record under the current day's key.
  An Item synced daily keeps its record. An Item not synced for the TTL
  loses it, together with its cursors' snapshots and tree states.
- Dropping an epoch key after `tee.store_envelope.epoch_retention_days`
  makes any older copy unreadable (RFC-0014).
- The consent eraser deletes the namespace by the consent-id prefix with
  `snapshots`, `sync_state` and `sync_heads`, under the same lease check.

### Keys and instance replacement

Nothing changes. The envelope keys derive from the enclave seed (RFC-0010).
A replacement instance obtains the seed from its sealed identity cache or
from a peer over RA-TLS (RFC-0009). If every instance is lost, a new seed
makes the consent records unreadable, so users consent again. The stored
transactions are then simply gone.

They can always be fetched again from Plaid and are bounded in time, so the
premise that persisted state is either re-fetchable or TTL-bounded still
holds.

### Concurrency

Accounts of one Item may sync at the same time.

- Ingest is guarded by `put_if_version` on the Item record (RFC-0012).
- Two ingests from the same stored cursor read the same changes. The one
  that loses the write reloads and drains from the winner's cursor, which
  usually returns an empty page.
- The per-account sync lease of RFC-0012 still serialises syncs of one
  account.

### Fingerprinting from stored data

On the client-blinded path, the client computes `canonical(tx)` (spec-0001:
bank identifier, currency, base, atto, direction and settlement seconds),
blinds it, has the committee evaluate the blinded point and unblinds the
result.

The canonical part of a `StoredTransaction` and the account's bank
identifier hold every input, with direction derived from `is_spending` as
today. Moving the fingerprint stage to that path therefore needs nothing
more from the provider.

### Classification

Today these rules state that transaction data is never persisted, and that
confidentiality at rest is a property of the data flow:

- `.ai-project/data-privacy-security.md` REQ-DP1
- `docs/data-flow-and-classification.md` §3
- `docs/tee-operations.md` §6.1 and its storage row
- `docs/tee-state-integrity-design.md` §3.1

This RFC adds one exception, and the documents are updated with the code
that starts storing:

> Transaction data is persisted only in `provider_sync`: the canonical and
> descriptive fields of the transactions a live cursor can still read,
> sealed under the epoch envelope, bounded by retention and erased with the
> consent. Raw provider payloads are never persisted.

For this namespace, confidentiality at rest becomes a cryptographic
property: an operator with database access reads ciphertext, and the keys
exist only inside the enclave.

### Threats and residuals

- **Size and timing.** The host sees each record's size and write time,
  which approximate an Item's transaction count and sync cadence. Keys
  carry the consent id, as in the other per-consent namespaces.
- **Exposure on enclave compromise.** A compromised enclave already sees
  every transaction in flight. It now also reads the retention window's
  history of every Item it holds.
- **Late changes to old transactions.** A change Plaid makes after a
  transaction became immutable is stored but not delivered.
- **Cost of a lost record.** A lost or expired record means a full drain,
  i.e. one longer Plaid call. The diff against the cursor's snapshot keeps
  the delivery correct.

## Stages

### Stage 1 — This RFC — *draft*

### Stage 2 — The store

- The `provider_sync` namespace, its domain store trait and its KV
  implementation.
- The namespace added to every provider's namespace list.
- The consent eraser.
- The classification documents.

### Stage 3 — The provider

- Ingest and `PlaidStoredSource`.
- The new cursor domain and the transition for cursors in the field.
- `plaid.immutable_after_days`.
- Metrics: drained pages, mutation restarts, write conflicts.
- Removal of `PlaidDateRangeFilter`, the held-id set and
  `/transactions/get`.

### Stage 4 — Blinded fingerprinting from stored data — *separate*

Follows the fingerprint service's client-blinded path.

## Compatibility

Cursors in the field have the current Plaid format (the Plaid cursor,
optionally with `!end:<micros>`, under the current Plaid labels). Such a
cursor is accepted for one sync:

1. It is authenticated, and its scope and day are checked as today. Its
   Plaid cursor is ignored.
2. The window starts at the end it carries. With no `!end:`, it starts at
   `end_timestamp − 24h`.
3. The previous snapshot is empty, because this provider never wrote one.
   Every transaction in the window is delivered as `Added`.
4. The commitment stage proves an `Added` for a key the tree already holds
   as a `Modified`. Stage 3 depends on it dropping an unchanged
   re-delivery, so the transition sync claims nothing twice.
5. The outgoing cursor has the new format.

Mutability tracking does not carry across the transition. Transactions
delivered before it are treated as immutable: a later change or removal
from Plaid is not delivered. This affects at most the
`immutable_after_days` before the switch.

## Open Questions

1. **`plaid.immutable_after_days`.** Proposed default: 7. A longer horizon
   delivers more of Plaid's late changes, at the cost of a larger snapshot
   and longer re-diffs.
2. **Epoch or seed sealing.** Proposed: epoch, for the daily key rotation
   and the time bound. Seed sealing would let a record outlive its cursors,
   with no benefit to a sync.
3. **`name` at rest.** It is the most personal stored field. It is in the
   gRPC response and in the content hash, so dropping it changes every leaf
   value and needs its own RFC.
4. **The transition.** Accept old cursors once (proposed), or require
   submitters to start new chains with a first sync?
5. **Ingest page size.** 100 today. Plaid allows up to 500, which shortens
   a full drain.
