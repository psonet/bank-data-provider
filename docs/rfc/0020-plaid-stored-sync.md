# RFC-0020: Stored Plaid Sync — Hold Changes per Account

- **Status**: Accepted
- **Created**: 2026-11-17
- **Depends on**: RFC-0002 (delta sync response), RFC-0010 (store envelope),
  RFC-0012 (state continuity, the per-account sync lease), RFC-0014 (erasure
  and key rotation), RFC-0019 (settlement day: the window and the cursor's
  day)
- **Revises**: the data classification rule that no transaction data is
  persisted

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
   provider parks the Plaid cursor before post-end entries by re-calling
   Plaid with a smaller page (`PlaidDateRangeFilter`), or carries a first
   sync's start bound in the cursor when Plaid has given none yet. A parked
   cursor is not a `has_more = false` cursor, so it dies with the next Item
   update (2).
4. **Every account reads the whole Item.** The sync calls
   `/transactions/sync` for the Item, while the cursor chain belongs to one
   account. An Item with N accounts is drained N times per day, and each
   sync discards the other accounts' changes.

## Requirements

- **R1.** No change to the gRPC API. A submitter sends the same requests,
  reads the same changes and commitment, and follows the same cursor rules
  (RFC-0002, RFC-0019 B1–B5).
- **R2.** Nothing settled after `end_timestamp` is delivered or claimed, and
  every change to a transaction settled inside a window is delivered by the
  sync that covers it or by a later one.
- **R3.** Every Plaid change is applied once, and only a `has_more = false`
  cursor is stored.
- **R4.** What is stored is the minimum a sync needs: no raw provider
  payload, sealed under the store envelope (RFC-0010), bounded in time,
  erased with the consent (RFC-0014).
- **R5.** A retry from the same cursor (RFC-0019 C3) sees the same state.
  Losing stored state costs a fresh drain from Plaid, never a wrong
  delivery.

## Non-Goals

- Teller and Yapily. They serve windows through the snapshot diff and keep
  working as they do.
- Ingesting on Plaid webhooks (`SYNC_UPDATES_AVAILABLE`). Ingest runs on a
  sync request; a webhook trigger can be added later without changing what
  is stored.
- Report data, the content hash, the leaf values and the gRPC
  `Transaction`.
- Moving fingerprinting to the client-blinded path. Held changes keep the
  fields it needs (see "What is stored"); the move is a separate change.

## Design

### One Plaid stream per account

`/transactions/sync` takes an `account_id`. With it, the updates and the
cursor cover only that account: a separate stream with its own cursor.
Plaid's cursor then belongs to the same account as the provider's cursor
chain, so:

- each account drains only its own changes, and
- each account's state is independent: syncs of different accounts never
  touch the same record, and syncs of one account are already serialised by
  the sync lease (RFC-0012). No lock or versioned write is needed.

Plaid requires a filtered stream to start from no cursor; a cursor of the
Item-wide stream must not be reused (see "Compatibility").

### The account state

```text
AccountSyncState {
    plaid_cursor:  String,                      // has_more = false only
    consumed_till: Timestamp,                   // end_timestamp of the last served window
    predecessor:   Option<Cursor>,              // the incoming cursor of the sync that wrote it
    held:          Map<transaction_id, Held>,   // received, not yet delivered
}

Held = Added(StoredTransaction)       // never delivered
     | Modified(StoredTransaction)    // delivered before, changed since
     | Removed                        // removed by Plaid since the last sync
```

`held` keeps one entry per transaction, with its latest content. Delivery
needs that, plus whether the submitter has seen the transaction before.

A state is stored under the client cursor that the sync issued, like the
snapshot and the tree state: `{consent_id}:{account_id}:{cursor}`.

### A sync: apply, then reduce

```text
state  ← load(consent, account, incoming cursor)     first sync: empty, no Plaid cursor
events ← drain /transactions/sync(account_id, state.plaid_cursor) to has_more = false
state  ← apply(state, events)
(state, changes) ← reduce(state, [start, end_timestamp])
store(consent, account, outgoing cursor, state); emit changes
```

**Drain.** Pages are buffered until `has_more = false`. On
`TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION` the drain restarts from the
stored Plaid cursor, a bounded number of times. As today:

- a last page reported as `NOT_READY`, or with an empty cursor, is
  `TemporarilyUnavailable`;
- `ITEM_LOGIN_REQUIRED` is `ReauthorizationRequired`.

**apply(state, events) → state** folds Plaid's changes in order:

| Event | `held` has no entry | `held` has `Added` | `held` has `Modified` or `Removed` |
|---|---|---|---|
| `added(tx)` | `Added(tx)` | `Added(tx)` | `Modified(tx)` |
| `modified(tx)` | `Modified(tx)` | `Added(tx)` | `Modified(tx)` |
| `removed(id)` | `Removed` | drop the entry | `Removed` |

A removal has no date. The commitment stage ignores a removal of a key the
tree never held, as today.

**reduce(state, filter) → (state, changes)** releases what the window
covers:

- a `Removed` entry is emitted and leaves `held`;
- an entry settled at or before `end_timestamp` is emitted as its `Held`
  kind and leaves `held`;
- an entry settled after `end_timestamp` stays held;
- on a first sync, an entry settled before `start` is dropped: the first
  window is the only one with a lower bound (RFC-0019 B2);
- `consumed_till` becomes `end_timestamp`.

A transaction released late, after its own day's window, is delivered by
the window that releases it, as the hold does today.

### The cursor and the state's lifetime

The client cursor keeps scope, sequence, the window end and the worldwide
day under the enclave-held cursor key (RFC-0019 B3), in the 48-byte
`CursorState` layout the Teller and Yapily cursors use. The Plaid cursor
moves into the stored state, so it no longer leaves the enclave.

Every sync writes its state under its outgoing cursor and leaves the state
under the incoming cursor in place:

- **Retry.** A retry from the same incoming cursor reads the same state and
  drains from the same Plaid cursor. Plaid keeps a durable cursor valid for
  at least a year, so the retry sees every change the failed attempt saw,
  and possibly more. A retry of the same day with the same window end
  issues the same outgoing cursor and replaces the state under it, as it
  replaces the snapshot and the tree state.
- **Cleanup.** A sync from cursor N proves the submitter received N, so the
  state under N's predecessor is no longer needed. The sync deletes it
  after its own write succeeds. A chain the submitter abandons expires with
  the namespace TTL.
- **A missing state** (expired, or lost to a store failure) is a fresh
  stream from no cursor. Its `consumed_till` is the incoming cursor's end,
  and `added` entries settled at or before it are dropped as delivered. A
  change to such a transaction made between the last sync and this one is
  not delivered; see "Threats and residuals".

### What is stored

Only held changes: transactions Plaid reported that the submitter has not
received yet. That is mostly the part of the current day that settled after
the window end.

```text
StoredTransaction {
    // Canonical part: the diff, the commitment and the fingerprint use it.
    id, status, amount { currency, base, atto }, settlement_date, is_spending,
    // Descriptive part: returned to the submitter, covered by the content hash.
    name, initiation_date,
}
```

- Each Plaid transaction is mapped once, at apply time, by the existing
  `plaid_transaction_to_domain`. The raw response is dropped.
- Not stored: the bank identifier, which belongs to the account and is
  stamped when released, and anything else in Plaid's response (merchant,
  location, counterparties, categories, payment metadata).
- `is_spending` is stored as derived. The category it is derived from is
  not. `is_mutable` is stored as mapped.
- A transaction rebuilt from a `StoredTransaction` and the account's bank
  identifier is identical to the one mapped from Plaid, so its content hash
  and leaf do not change.
- The canonical part holds every input of the fingerprint preimage
  (spec-0001: bank identifier, currency, base, atto, direction, settlement
  seconds), with direction derived from `is_spending` as today. A held
  transaction is therefore canonicalised the same way when it is released.

### Sealing and erasure

- The states live in a new namespace, `plaid_sync`, under the `epoch`
  envelope with a TTL of `commitment.retention_days`, like `snapshots` and
  `sync_state`.
- Dropping an epoch key after `tee.store_envelope.epoch_retention_days`
  makes any older copy unreadable (RFC-0014).
- The consent eraser deletes the namespace by the consent-id prefix,
  together with `snapshots`, `sync_state` and `sync_heads`.

### Keys and instance replacement

Nothing changes. The envelope keys derive from the enclave seed (RFC-0010).
A replacement instance obtains the seed from its sealed identity cache or
from a peer over RA-TLS (RFC-0009). If every instance is lost, a new seed
makes the consent records unreadable and users consent again, and the
stored states are gone with them.

A stored state can always be fetched again from Plaid and is bounded in
time, so the premise that persisted state is either re-fetchable or
TTL-bounded still holds.

### Classification

Today these rules state that transaction data is never persisted, and that
confidentiality at rest is a property of the data flow:

- `.ai-project/data-privacy-security.md` REQ-DP1
- `docs/data-flow-and-classification.md` §3
- `docs/tee-operations.md` §6.1 and its storage row
- `docs/tee-state-integrity-design.md` §3.1

This RFC adds one exception, and the documents are updated with the code
that starts storing:

> Transaction data is persisted only in `plaid_sync`: the canonical and
> descriptive fields of the transactions an account's stream reported and
> the submitter has not yet received, sealed under the epoch envelope,
> bounded by retention and erased with the consent. Raw provider payloads
> are never persisted.

For this namespace, confidentiality at rest becomes a cryptographic
property: an operator with database access reads ciphertext, and the keys
exist only inside the enclave.

### Threats and residuals

- **Size and timing.** The host sees each state's size and write time,
  which approximate how many transactions an account has held and how
  often it syncs. Keys carry the consent and account ids, as in
  `snapshots`.
- **Exposure on enclave compromise.** A compromised enclave already sees
  every transaction in flight. It now also reads the held transactions,
  usually less than a day per account.
- **A lost state.** A sync that finds no state does not deliver a change
  Plaid made since the last sync to a transaction the submitter already
  received, nor a transaction Plaid reported in that time that settled at
  or before the last window's end. The transition below has the same
  window, counted from the last window's end.

## Stages

### Stage 1 — This RFC — *accepted*

### Stage 2 — The store — *implemented*

- The `plaid_sync` namespace, declared by the Plaid binary alone as an
  extra namespace of the shared store wiring, which seals it under `epoch`
  and erases it with the consent.
- The consent eraser.
- The classification documents.

### Stage 3 — The provider — *implemented*

- The account state, its store trait and its KV implementation in
  `bdp-plaid`, as `KvChainStore` lives with the reference rates.
- `account_id` on `/transactions/sync`.
- `apply` and `reduce` replace the cursor re-positioning in
  `PlaidDateRangeFilter`.
- The cursor without the Plaid cursor, and the transition.
- Metrics: drained pages, mutation restarts, held and released changes.

## Compatibility

A cursor in the field carries an Item-wide Plaid cursor or a first sync's
start bound, under the current Plaid labels, and no window end. It is
accepted for one sync:

1. It is authenticated, and its scope and day are checked as today.
2. Its Plaid cursor is ignored: a filtered stream must start from no
   cursor.
3. The account's stream is drained from the start.
4. A cursor with a start bound delivered nothing yet, so the sync is a
   first sync from that bound.
5. Otherwise `consumed_till` is 10:00Z of the day it carries, the earliest
   end B2 allows for that day. `added` entries settled at or before it were
   delivered before, or fell before the chain's first window, and are
   dropped. A bound taken from the request instead would drop the days a
   submitter skipped (RFC-0019 C3). An entry between that bound and the
   real end is delivered again, and the commitment proves a re-delivered
   `Added` for a key it holds as `Modified`.
6. The outgoing cursor has the new format.

## Resolved Questions

1. **Removing the predecessor state.** The next sync deletes it. Leaving it
   to the TTL would keep more held data at rest.
2. **The transition.** Old cursors are accepted once; submitters keep their
   chains.
3. **`name` at rest.** It stays. It is the most personal held field, but it
   is in the gRPC response and in the content hash, so dropping it changes
   every leaf value and needs its own RFC.
4. **Drain page size.** 500, Plaid's maximum, which shortens the first
   drain of an account.
