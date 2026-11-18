# RFC-0022: Expired Sync State — A Typed Refusal and a Fresh Start

- **Status**: Draft (the provider side is in PR #160)
- **Created**: 2026-11-18
- **Depends on**: RFC-0012 (sync head, lease, sequence), RFC-0014 (epoch
  keys, erasure), RFC-0015 (batch seal, settlement), RFC-0019 (settlement
  day, enclave-keyed cursors), RFC-0020 (stored Plaid sync)
- **Revises**: the error contract of `ListTransactions`, which gains one
  typed detail; `docs/tee-operations.md` §8.2 ("What consumers see")

## Problem Statement

Each sync stores the account's commitment tree state under the sync's
outgoing cursor (`sync_state`). A snapshot-diff provider (Teller, Yapily,
the mock) also stores a transaction snapshot under it (`snapshots`), and
Plaid stores the account's stream position and held changes (`plaid_sync`,
RFC-0020). All three namespaces expire with `commitment.retention_days` (60
by default since PR #160, the longest RFC-0014 allows), and all are sealed
under a daily epoch key that is erased after
`tee.store_envelope.epoch_retention_days` (RFC-0014, default 60). The
account's sync head (`sync_heads`) has no TTL and is sealed under the
deployment key.

What a sync does with a cursor that has no stored state has changed:

1. **On main, it restarts silently.** `TransactionSyncCommitment::load_changes_leased`
   (`crates/bdp-sync-commitment/src/commitment.rs`) takes `T::new()` when
   `sync_state_store.load` returns nothing. Any missing state (expired,
   erased, deleted or never issued) restarts the chain from an empty tree,
   whatever the cause.
2. **In PR #160 (commit "fix(commitment): refuse a cursor that no tree state
   backs"), it is refused** with `INVALID_ARGUMENT`. Only a start date may
   begin from an empty tree.

The refusal is right: continuing silently hides a rollback or a deletion. It
also covers normal expiry. A consent that waits weeks for reauthorization,
or an account nobody syncs, outlives the retention period. Its head and its
cursor are still there. Its state is not. An account that is synced every
day never gets there: every finished sync stores a fresh state under a new
cursor, even when it delivers no record.

3. **Such an account can never be continued.** A client that persists
   cursors and treats `INVALID_ARGUMENT` as final fails the account on every
   sync, and nothing in the refusal tells it that this cursor, unlike a
   malformed request, has a remedy.

This RFC keeps the refusal and makes it actionable. The refusal names its
cause in a typed detail, and the client starts the account again with a
first sync of the day it asked for. An account that was idle is treated as
having had no activity in that time: the idle period is not read.

## Requirements

- **R1.** A cursor with no stored state is refused, and the refusal is told
  apart from every other invalid request by a typed detail, not by its
  message.
- **R2.** A client can continue such an account on its own, without an
  operator.
- **R3.** Starting again settles no record twice and reuses no seal id or
  settlement id.
- **R4.** Starting again needs no retention beyond RFC-0014's and no new
  stored field.
- **R5.** Starting again is visible to a consumer that checks continuity.
- **R6.** A state that is present but does not open to the head's root is
  not recovered automatically.

## Non-Goals

- **Reading the idle period.** "Alternatives considered" describes a
  provider-side restart that reads it, and why it is not chosen now.
- **Recovering amendments and removals of records delivered before the
  fresh start.** The new chain cannot know them. "Providers" states what is
  lost per provider.
- **Authenticating gRPC callers.** Who may call `ListTransactions` is a
  separate change.
- **A marker field on the wire.** "On the wire" shows that the signed fields
  already show the fresh start.
- **Changing retention, the epoch length or the fingerprint preimage.**

## Design

### The refusal

The commitment stage decides at the one place it already reads the state
(`load_changes_leased`, first page). When the state for `(consent_id,
account_id, incoming_cursor)` is missing and the cursor is not `NO_CURSOR`,
the sync ends with `DomainError::CursorStateNotHeld { consent_id,
account_id }` before the provider is asked. The lease is released and
nothing is written.

On the wire this is `INVALID_ARGUMENT` with the typed detail
`CursorStateNotHeldError` (`net.pso.sra.provider.common.v1`, `errors.proto`):

```proto
message CursorStateNotHeldError {
  option (net.pso.common.v1.server_error) = {
    error_code: OPERATION_ERROR_CODE_INVALID_INPUT
    is_retryable: false
    grpc_status_code: GRPC_STATUS_CODE_INVALID_ARGUMENT
  };

  string consent_id = 1;
  string account_id = 2;
}
```

`ListTransactions` lists it in its `method_errors`. The status code and the
message are the ones PR #160 already returned, so a client that does not
know the detail behaves as before.

Two cases share the outcome and one does not:

- **Expired and never issued are one case.** The stage cannot tell a state
  that expired from a cursor that was never issued, and it does not need
  to: the remedy is the same, and the remedy uses no cursor.
- **A state that does not open to the head's root is another case.** It
  stays a plain `InvalidRequestError`. The state is there and it is wrong,
  which is a store fault. A client must not start again over it on its own.

### The fresh start

The client drops the cursor and sends a first sync for the day it was
asking for: `start_timestamp = end_timestamp − 24h` (RFC-0019 B2). For the
provider this is a first sync on an account that already has a sequence,
which `docs/tee-operations.md` §8.2 calls "the designed signal":

- The tree is `T::new()`. `prev_commitment_root` is its root, the value a
  first sync carries. The head's `sequence` advances by one
  (`handle.head.sequence + 1`), as for every sync.
- The provider reads the requested day. Teller, Yapily and the mock read the
  window and diff against an empty snapshot, so every record of the day is
  `ADDED`. Plaid drains the account's stream from its start (RFC-0020) and
  delivers the records of the day.
- The new state is stored under the outgoing cursor and the head advances.
  The chain continues from that cursor like any other, and the retention
  clock for the new state starts here.

Nothing records that a fresh start happened, and nothing has to. Until the
client has saved the new cursor it still holds the stale one. A fresh start
that fails, or whose response is lost, is followed by the same request, the
same refusal and the same first sync.

### On the wire

One typed detail is added. No signed payload changes. The commitment
signature (tag `0x13`, `commitment_signing_message` in
`crates/bdp-sync-prover/src/identity.rs`) covers `prev_commitment_root`,
`commitment_root`, `next_cursor`, `transaction_count`, `sync_timestamp`,
`rm_digest`, `sequence` and the evidence digest. A verifier therefore sees
from signed fields that `sequence` advanced by one and that
`prev_commitment_root` is the empty tree's root, not the root it pinned.
That is a genesis-rooted commitment after a gap, and a continuity check that
expects `(sequence + 1, prev = root)` (RFC-0012, the CLI's `--after`)
rejects it, as it rejects any first sync on an existing account.

Signed fields do not show why the chain started again. The typed refusal
that came before it does, to the client that received it.

## Impact

### Chain and heads (RFC-0012)

- **Sequence.** `handle.head.sequence + 1`, as for any sync. The enclave's
  in-memory mark (`seen`) moves up, so `StateRegressed` is unaffected.
- **Previous root.** The empty tree's root. This is the only change a
  continuity-checking verifier sees.
- **Head.** `cursor`, `commitment_root` and `updated_at` move as for any
  sync. The record keeps its format.
- **Lease.** Taken before the state is read and held to `advance`, as today.
  The refusal releases it.
- **Equivocation.** Two commitments with the same `sequence` and different
  roots remain an equivocation. A fresh start never reuses a sequence.

### The day rule (RFC-0019)

A first sync obeys B2: its window is exactly the day it names. The cursor
rule (B3, `WorldwideDayNotAfterCursorError`) does not apply, because there
is no cursor. The provider therefore does not stop a client from naming a
day the old chain already settled. Two things do: a client that keeps the
day beside its cursor refuses that day itself, and a record the old chain
claimed is not claimed again (see "Fingerprints").

Every record of the fresh start settles under the day the request names
(RFC-0019 B6). A day that has not ended is refused with `DayNotEndedError`
as for any sync.

### Settlement and seals (RFC-0015, RFC-0017)

- **`seal_id`** and **`settlement_id`**
  (`crates/bdp-seal-codec/src/settlement.rs`) both take the commitment's
  `sequence`, which the fresh start advances. It cannot reproduce an id an
  earlier sync used.
- **`ctx`** (`derive_ctx` in `crates/bdp-sync-fingerprint/src/stage.rs`)
  hashes the attester, the consent, the account and, for a first sync, its
  start instant. A fresh start of a day has the context of a first sync of
  that day. A retry of the same fresh start derives the same context, so its
  claims are idempotent. A fresh start of another day has another context.
- **Pool count.** A sync claims into at most `MAX_SEALS = 5` pools. A one-day
  window cannot widen that.

### Fingerprints

A record the old chain delivered and claimed can come back as `ADDED` when
the fresh start names a day the old chain covered. Its fingerprint was first
claimed under an earlier context. The service answers
`DEDUP_STATUS_DUPLICATE`, which `NotFingerprinted::from_verdict`
(`crates/bdp-sync-fingerprint/src/claim.rs`) maps to `ClaimedElsewhere`.
Such a record is in no pool of this batch. The seal's `count` and `f_fold`
do not include it, and the settlement cannot total it again.

A record first claimed by an interrupted attempt of the same fresh start
returns `Idempotent` and is part of the batch, as a retry should be.

### Providers

The new tree holds only the keys the fresh start delivers. `prove_batch`
(`crates/bdp-sync-commitment/src/commitment.rs`) drops a `MODIFIED` or
`REMOVED` change for a key the tree lacks and proves an `ADDED` against
absence. What that means:

| | Teller, Yapily, mock | Plaid |
|---|---|---|
| Window of the fresh start | The requested day | The requested day, out of a drain of the account's stream from its start |
| Record of the idle period | Not read | Not read |
| Record delivered before, in the window | `ADDED` again, with its current content. A consumer upserts. | `ADDED` again |
| Earlier record amended later | `ADDED` with the new content if a later window covers it. Else not seen. | `MODIFIED`, dropped by the guard. **Lost.** |
| Earlier record removed or cancelled later | No `REMOVED`, since no snapshot holds it. **Lost.** | `REMOVED`, dropped by the guard. **Lost.** |
| New record | `ADDED` | `ADDED` |

The loss is permanent for those keys: the tree never holds them, so a later
amendment is dropped too. A first sync on an existing account always had
this gap, and so did the silent restart on main.

### Consumers

A consumer that persists cursors must:

1. Read the typed detail. On `CursorStateNotHeldError` it discards the
   cursor and sends a first sync for the same day. Every other
   `INVALID_ARGUMENT` stays final for the request.
2. Treat an `ADDED` for a transaction it already holds as known: upsert its
   content, never insert a second record.
3. Accept a commitment whose `prev_commitment_root` is the empty tree's
   root, with `sequence` above the last it accepted, as a new chain and not
   as an equivocation, and pin `(sequence, commitment_root)` from it.
   Equivocation stays two roots for one `sequence`.
4. Not read the absence of a `REMOVED` after a fresh start as confirmation:
   a pending record it holds from before that the stream does not mention is
   unconfirmed, not unchanged.
5. Know the gap. Records dated in the idle period are never delivered on
   this path.

### Retention and erasure (RFC-0014)

Nothing changes. The fresh start stores what a first sync stores, in the
same `epoch`-sealed namespaces under the same TTL. No expired state is
brought back, and the head gains no field.

## Threats and residuals

- **Who can start a chain again.** Whoever may send a first sync for the
  account, which is allowed today and is a visible, sequenced fork. The
  typed detail adds no capability.
- **What the detail reveals.** That no state is held for the cursor, which
  the message of the plain refusal already said, and the two ids the caller
  sent.
- **A host that controls the store.** Deleting a state turns the next sync
  into this refusal, and a client that follows this RFC then starts again.
  The effect is bounded: a genesis-rooted commitment at the next sequence,
  the gap above, and no double settlement. On main the deletion alone forced
  a silent restart.
- **The gap.** Records dated in the idle period are not settled through
  this path. That is the accepted cost of the design, not a fault to
  detect.
- **Lost removals.** A fresh start can hide a removal from a consumer (see
  "Providers"). It cannot create a settlement.
- **gRPC authentication** is a separate change. Nothing here relies on it
  beyond what PR #160 already does.

## Alternatives considered

- **Restart the chain in the provider, from the head's own cursor.** The
  earlier draft of this RFC. The provider would detect expiry from the
  head's age, restart from an empty tree and read from the cursor's
  position, so the idle period is read and no client changes its cursor
  handling. It needs a `restart_cursor` field on the head so an interrupted
  restart can be retried, a mode in which the adapter diffs against an empty
  snapshot, and answers on how weeks of records settle under one day. It is
  not chosen now because an idle account is treated as having had no
  activity, which makes the simpler remedy enough. It can be added later on
  top of this design: the typed refusal stays the outcome of every case such
  a restart would not take, so a client written for this RFC keeps working.
- **A plain refusal with no typed detail.** The client must read the
  message, or treat every invalid request alike. It then either fails the
  account for good or starts again over real request errors.
- **Keep the head's state for as long as the head exists.** The state would
  move off the daily epoch key to the deployment key and live as long as the
  consent. Transaction-derived data would then outlive `epoch_retention_days`,
  which contradicts RFC-0014.
- **Only raise the retention.** Bounded by the epoch retention, since a state
  under an erased key reads as absent (RFC-0014, `tee-operations.md` §6.4).
  PR #160 raises it as far as that allows. It delays the problem and does
  not remove it.
- **The earlier silent restart for any missing state.** It cannot tell expiry
  from a deleted state or a rolled-back store, and it shows nothing but the
  root. PR #160 removed it for these reasons.

## Stages

### Stage 1 — Provider (PR #160)

- `DomainError::CursorStateNotHeld`, raised by the commitment stage for a
  cursor with no stored state.
- `CursorStateNotHeldError` in `errors.proto`, in the `method_errors` of
  `ListTransactions`, and in the mapping of `crates/bdp-grpc/src/error.rs`.
- Docs: `docs/tee-operations.md` §8.2 and the error table of
  `crates/bdp-grpc/README.md`.
- Tests: `test_a_cursor_without_tree_state_is_refused` (refused before the
  provider is asked) and `a_cursor_without_state_is_a_typed_invalid_argument`.
- **Milestone**: the refusal carries the typed detail.

### Stage 2 — Provider tests of the fresh start

- A first sync after the refusal: `sequence + 1`, the empty tree's
  `prev_commitment_root`, a tree of the day's records only.
- A re-sent record claimed under an earlier context is `ClaimedElsewhere`
  and outside the seal's `count`.
- `seal_id` and `settlement_id` differ from the old chain's.
- A retry of the same fresh start derives the same context.
- Validator: per-change signatures and proofs verify against the empty root.
  A `--after` continuity check rejects the commitment.

### Stage 3 — Consumers (external)

Each consumer has the behaviour of "Consumers" before it runs against a
provider release that carries stage 1. Otherwise an account idle past the
retention fails every sync, as it does for a client that treats the refusal
as final.

## Open questions

1. **A first sync at any time.** A caller may fork an account with a first
   sync whether or not its cursor still has state. Should the provider allow
   it only after this refusal?
2. **A signed marker.** Signed fields show a genesis-rooted commitment at a
   higher sequence and cannot separate a fresh start after expiry from any
   other first sync on an existing account. Does a consumer need a marker in
   the signed commitment payload? It would change the `0x13` layout and
   every verifier.
3. **The empty tree's root.** `docs/tee-operations.md` §8.2 calls it
   all-zero. The root is a serialized commitment to an empty vector
   (`VerkleSyncCommitment::root`), which may not be all-zero bytes. The byte
   value needs to be read off a real run before a consumer hard-codes it.
