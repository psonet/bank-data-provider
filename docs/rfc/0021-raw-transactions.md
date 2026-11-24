# RFC-0021: Raw Transactions — a Date-Range Read Outside the Sync

- **Status**: Implemented
- **Created**: 2026-11-20
- **Depends on**: RFC-0002 (delta sync response), RFC-0012 (state
  continuity, quarantine), RFC-0019 (settlement day: the one-day window)
- **Revises**: nothing

## Problem Statement

`ListTransactions` is the only way to read transactions, and it is built for
settlement:

1. **It reads one day.** A first sync must cover exactly the day it names:
   `start_timestamp == end_timestamp - 24h` (RFC-0019 B2). A consumer cannot
   ask for an account's history.
2. **It changes state.** Each call advances a cursor chain, writes the
   snapshot or the Plaid account state, updates the commitment tree, and
   claims records with the deduplication network. A read made for display
   would consume days that settlement still needs.
3. **It returns changes, not transactions.** The stream is a diff against the
   previous sync, with proofs, signatures, settlement amounts and
   fingerprints that a display-only consumer does not use.
4. **It hides the direction.** Every provider maps the amount to its absolute
   value, and `Money` is unsigned. What remains is `is_consumption`, a
   heuristic that says "consumer spending or not". A salary and a transfer to
   a savings account look the same.

A consumer that shows a user their account history, such as a personal
finance management view built when a consent is first connected, needs the
opposite: a date range, no side effects, every transaction, and the
direction of each.

## Requirements

- **R1.** A new RPC returns the transactions of one account in a
  caller-supplied range `[start_timestamp, end_timestamp)`.
- **R2.** The read has no side effects in the provider: it reads and writes
  no sync state (snapshots, tree states, sync heads, `plaid_sync`), takes no
  sync lease, issues no cursor, and does not call the exchange-rate or
  deduplication services.
- **R3.** Nothing is filtered by eligibility. Pending, posted and cancelled
  transactions are returned, consumption or not, inflow or outflow.
- **R4.** Each transaction carries the fields `Transaction` carries today,
  plus its direction as the provider reported it.
- **R5.** `ListTransactions` does not change: its messages, its stream, the
  content hash, the leaf values and the fingerprint preimage stay as they
  are.
- **R6.** Nothing is persisted, and no transaction data is logged
  (REQ-DP1, REQ-DP2).

## Non-Goals

- Signing or attesting the response. See "Threats and residuals".
- Descriptive fields the provider mappers drop today: merchant, category,
  counterparty, location, payment metadata. They can be added to the raw
  record later without changing this design.
- A provider's original payload. The response is the uniform `Transaction`,
  not provider JSON.
- Change tracking. A raw read is a point-in-time list; it has no cursor and
  reports no modifications or removals.
- Currency conversion and fingerprinting of raw records.
- Authentication of the caller inside the service. The RPC is exposed like
  the existing ones.

## Design

### The RPC

```proto
service TransactionService {
  rpc ListTransactions(...) returns (stream ListTransactionsResponseItem);   // unchanged

  // Lists the transactions of one account in a date range, as the provider
  // reports them now. Reads and writes no sync state. Nothing in the
  // response is signed.
  rpc ListRawTransactions(ListRawTransactionsRequest) returns (stream RawTransaction);
}

message ListRawTransactionsRequest {
  string consent_id = 1;
  string account_id = 2;
  // Inclusive.
  google.protobuf.Timestamp start_timestamp = 3;
  // Exclusive.
  google.protobuf.Timestamp end_timestamp = 4;
}

enum TransactionDirection {
  TRANSACTION_DIRECTION_UNSPECIFIED = 0;
  // Money left the account.
  TRANSACTION_DIRECTION_OUTFLOW = 1;
  // Money entered the account.
  TRANSACTION_DIRECTION_INFLOW = 2;
}

message RawTransaction {
  Transaction transaction = 1;
  TransactionDirection direction = 2;
}
```

- The RPC lives in `TransactionService`, so the build list, the health
  registry and the server wiring do not change.
- The stream carries one `RawTransaction` per item and ends when the range
  is exhausted. There is no terminal message: a stream that ends without an
  error is complete.
- A stream that ends with an error is void. The caller discards what it
  received and calls again; there is nothing to resume from.
- The order of items is not specified.
- `direction` is a field of the wrapper, not of `Transaction`. The sync
  path keeps sending the same `Transaction`, and nothing the enclave signs
  changes (R5).

### The range

A transaction belongs to the range by its settlement timestamp, or by its
initialization timestamp when it has not settled:

```text
t = settlement_timestamp ?? initialization_timestamp
start_timestamp <= t < end_timestamp
```

- A transaction with neither timestamp is not returned.
- `end_timestamp` may lie in the future; the provider returns what exists.
- The request is refused with `INVALID_ARGUMENT` (`InvalidRequestError`)
  when either bound is missing or when `start_timestamp >= end_timestamp`.
- The length of the range is not limited; see "Resolved Questions".
- Providers that take calendar dates are asked for the dates that cover the
  range, and the exact bounds are applied in the service afterwards.

How far back a provider can answer depends on the provider and on the
consent. A range that starts before the available history returns what is
available, without an error.

### What a raw read skips

The sync pipeline is provider → adapter → commitment → exchange rate →
fingerprinter → prover → orchestrator (REQ-P1). A raw read is not a
variant of that pipeline and does not reorder it. It is a second, shorter
path:

```text
provider.load_raw(range)  →  range filter  →  stream
```

| Step of a sync | Raw read |
|---|---|
| Consent lookup, `Authorized` check, access token | same |
| Bank identifier | same; it is a field of `Transaction` |
| Quarantine check (RFC-0012) | same: a quarantined instance serves no transaction data |
| Day window, settlement currency, cursor day (RFC-0019) | skipped: there is no day and no cursor |
| Sync lease (RFC-0012) | skipped: no state to protect |
| Snapshot diff, Plaid `apply` / `reduce` | skipped |
| Commitment tree and proofs | skipped |
| Exchange rate and reference check | skipped |
| Fingerprint, claim, seals | skipped |
| Change signature, commitment signature, attestation | skipped |

A raw read and a sync of the same account can run at the same time. They
share only the consent record, which both read.

### The provider trait

A new trait sits beside `TransactionIntegration` and
`TransactionSyncIntegration`:

```rust
pub trait RawTransactionIntegration: Send + Sync {
    /// Provider-specific position of the next page (an offset, a cursor).
    type Page: Debug + Send + Sync;

    fn load_raw(
        &self,
        consent_id: &str,
        account_id: &str,
        consent_token: &str,
        options: RawLoadingOptions<Self::Page>,   // range, bank identifier, page
    ) -> impl Future<Output = Result<RawBatch<Self::Page>, DomainError>> + Send;
}

pub struct RawRecord   { pub transaction: Transaction, pub direction: Direction }
pub struct RawBatch<P> { pub records: Vec<RawRecord>, pub next: Option<P> }
```

- The domain `Transaction` is not changed. `direction` travels beside it, so
  the content hash, the stored `plaid_sync` layout and the fingerprint
  preimage are untouched (R5).
- Each provider's mapper is split into a function that returns the
  transaction and the direction. The sync path calls it and drops the
  direction; the raw path keeps both.
- A page may hold records outside the range. `RawTransactionOrchestrator`
  applies the exact bounds and drops an id it has already sent. A record
  without an id is never dropped as a repeat.
- A provider's next page position must differ from the one it was asked
  for. When it does not, the orchestrator ends the read with an error.
- A record a provider's mapper cannot map is left out with a warning, in
  every provider. One such record does not fail the range.
- The orchestrator pulls batches and sends items through a bounded channel
  (RS-C4), so a slow reader holds back the provider paging.
- `TransactionGrpcApi` holds the raw orchestrator beside the sync one. They
  share the consent operations and nothing else.

### Per provider

| Provider | Fetch | Direction |
|---|---|---|
| Yapily | The existing date-range call (`from`, `before`, paged by offset), asked one day wider on each side, because the range is applied on the booking time and that can fall on another day than the date the provider filters on. | The direction its client already derives from the sign: negative is an outflow (`Debit`), positive an inflow (`Credit`). |
| Teller | The existing newest-first paging, stopped once a page passes `start_timestamp`. | Sign of the reported amount: negative is an outflow, as `is_spending` reads it today. |
| Plaid | `/transactions/get` with `start_date`, `end_date`, `options.account_ids`, `count = 500`, paged by `offset`. The dates are asked one day wider on each side, because a record's `datetime` can fall on another UTC date than the `date` Plaid filters on. | Sign of the reported amount: positive is an outflow. |
| Mock | A range query of its own on its store, on `COALESCE(settlement_date, initiation_date)`, ordered by id. The sync's query is not reused: it leaves cancelled records out and carries pending ones from before the window. | From `is_spending`: its store keeps unsigned amounts, and its generator makes spending records and funding (income) records. Spending is an outflow, anything else an inflow. |

A zero amount has direction `UNSPECIFIED` for every provider.

**Plaid.** `/transactions/get` is in the generated client and has no
wrapper yet. It is chosen over a fresh `/transactions/sync` drain because:

- it takes the range, so it reads 90 days rather than the whole log;
- it has no cursor, so it cannot touch the stream of RFC-0020;
- it returns pending and posted transactions in one list.

Error mapping follows the sync path: `ITEM_LOGIN_REQUIRED` is
`ReauthorizationRequired`, and `PRODUCT_NOT_READY` is
`TemporarilyUnavailable`, because Plaid has not finished its first pull.

**Plaid's historical pull.** Plaid loads an Item's recent history first
and the rest later, and `/transactions/get` returns whatever is loaded
without saying which. A read in that gap would return a short history as
if it were the whole range. So before the first page the read asks for
the Item's `transactions_update_status`, and answers
`TemporarilyUnavailable` until it is `HISTORICAL_UPDATE_COMPLETE`. A
caller that retries gets the range once the pull is complete.

The status is only reported by `/transactions/sync`. The read makes one
such call with no cursor and a single record, and drops the cursor it
returns. The stored stream of RFC-0020 is neither read nor written.

**Offset paging.** Yapily and Plaid page by offset over a list that can
change between pages. The orchestrator drops an id it has already sent in
the same call. A transaction that moves across a page boundary in the other
direction can be missed; see "Threats and residuals".

### Errors

| gRPC code | Detail | When |
|---|---|---|
| `NOT_FOUND` | `ConsentNotFoundError` | no such consent |
| `FAILED_PRECONDITION` | `InvalidConsentStatus` | the consent is not `Authorized` |
| `FAILED_PRECONDITION` | `BankIdentifierUnavailableError` | as in a sync |
| `INVALID_ARGUMENT` | `InvalidRequestError` | bounds missing or reversed |
| `UNAUTHENTICATED` | `ReauthorizationRequired` | the consent holds no token, or the provider reports that the user must authorize again, where its sync mapping does so |
| `UNAVAILABLE` | `OperationError` | the provider has not finished its first pull, or the instance is quarantined |
| `INTERNAL` | `OperationError` | anything else: a provider that is unreachable or answers with an error, or paging that does not advance |

They are declared on the RPC with `method_errors` (REQ-PB5).

### Configuration

None. The raw read adds no configuration key.

### Metrics

- `raw_transactions_requests_total{outcome}`: calls, by `ok`, `cancelled`
  (the reader dropped the stream) or the error kind.
- `raw_transactions_returned_total`: transactions streamed.
- `raw_transactions_provider_pages_total`: provider pages read.

Provider calls are counted under `provider_api_calls_total` and
`provider_api_latency_seconds` with `operation="load_raw"`.

### Classification

`docs/data-flow-and-classification.md` gains the raw read as a second flow
of transaction data in transit. Nothing is added at rest: the rule "Raw
provider payloads are never persisted" and the single `plaid_sync` exception
(RFC-0020) stand as they are.

### Threats and residuals

- **No provenance.** The response is not signed, carries no proof and no
  attestation. A consumer cannot show a third party that a raw record came
  from the enclave, and a party between the enclave and the consumer could
  alter it. Raw records are for display. Anything that settles must come
  from `ListTransactions`.
- **More data per call.** A sync exposes one day of an account; a raw read
  exposes whatever range the caller names, up to the history the provider
  holds. The caller is the same party in both
  cases, and the RPC is reachable by whoever can reach `ListTransactions`.
  An operator that restricts callers at the transport must cover the new
  method.
- **Provider quota.** A raw read is extra provider calls on the consent's
  token. With Yapily and Plaid a range of 90 days is one to a few pages
  per account for typical volumes. Teller pages newest-first from the
  present, so a range in the past also costs the pages between now and
  its end.
- **Not a snapshot.** Paging by offset over a changing list can miss a
  transaction or, before the duplicate drop, repeat one. A raw read is
  consistent enough for display and is not a basis for reconciliation.
- **Shorter history than asked.** The provider returns what it has. The
  response does not say that the range was cut.
- **Plaid's update status can be unknown.** The read waits for Plaid's
  historical pull (see "Plaid" above). When Plaid reports the status as
  unknown the read is served, and it can then hold only the part of the
  range that is loaded. The behaviour of the status is taken from Plaid's
  documentation and is not verified against the live service.
- **Teller's stop rule.** Paging stops after the first page that holds a
  record older than the range, as in the sync. A back-dated record among
  newer ones ends the read before older pages that are still in range.
- **Direction is the provider's sign.** It is reported as received. Teller's
  sign convention is under-specified in its documentation, as the existing
  mapper notes.
- **Date-only providers.** Teller reports a calendar date, and Plaid often
  does. Such a record sits at 00:00 UTC of its date, so a range that starts
  later in a day does not include that day's date-only records. A caller
  that wants whole days aligns its bounds to UTC midnight.

## Stages

### Stage 1 — This RFC — *done*

### Stage 2 — The API and the read path — *done*

- The proto: `ListRawTransactions`, its request, `RawTransaction`,
  `TransactionDirection`, the declared errors.
- `RawTransactionIntegration`, `RawRecord`, the orchestrator and the gRPC
  handler with the range check, the quarantine check and the metrics.
- Mock, Yapily and Teller: the mapper split and `load_raw` over their
  existing range fetch.

### Stage 3 — Plaid — *done*

- A `/transactions/get` wrapper in the Plaid client, with its error mapping.
- The mapper split and `load_raw`.

### Stage 4 — Documents — *done*

- `docs/data-flow-and-classification.md`, the README API section and RFC
  table, the `bdp-grpc` README, the new-provider guide.

## Compatibility

- The change is additive: one RPC, three messages and one enum in the
  existing package. `buf breaking` passes.
- `ListTransactions`, its messages and every signed payload are unchanged.
  A consumer that does not call the new RPC sees no difference.
- A consumer calling `ListRawTransactions` on a deployment that predates
  it receives `UNIMPLEMENTED`.

## Resolved Questions

1. **Quarantine.** A quarantined instance refuses a raw read, although the
   read touches no state the quarantine protects. The RPC belongs to the
   transaction service, which a quarantined instance reports as
   `NOT_SERVING`; serving one of its methods would contradict that.

2. **No limit on the range.** The provider's own history bounds what a
   call can return, the stream is paged and back-pressured so a long range
   holds no more records in memory than a short one, and the caller is the
   party that already reads the same account day by day. What grows with
   the range is the set of id hashes the duplicate drop keeps, 32 bytes a
   record. A configured maximum would add a key to every provider's
   configuration and protect nothing.
3. **Direction without a schema change in the mock.** The mock derives it
   from `is_spending` and stores nothing new.
