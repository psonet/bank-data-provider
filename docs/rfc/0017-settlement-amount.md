# RFC-0017: Settlement Amount — Currency Conversion in the Provider

- **Status**: Stages 1, 4 and 5 implemented (the provider converts, the seal totals the settlement amounts, batch lookup); stage 2 external; stage 3 specified by RFC-0018 — see "Stages"
- **Created**: 2026-09-11
- **Depends on**: RFC-0002 (delta sync response, `TransactionChange`),
  RFC-0015 (batch seal, `certified_total`), RFC-0016 (upstream pinning in
  the runtime manifest)
- **Revises**: RFC-0015 "Where the numbers come from" — the certified total
  becomes computable for a batch that spans currencies

## Problem Statement

A record leaves the provider in the currency the bank reported it in. The
transaction processor that consumes the stream settles every consent in one
**settlement currency**, so for each record whose currency differs it asks an
exchange-rate service for a rate and multiplies. Four things are wrong with
where that happens:

1. **The provider cannot total a batch.** `BatchSeal.certified_total`
   (RFC-0015) is the sum of the claimed records "in the currency the batch
   settles in". The prover has no converted amounts, so a batch whose
   records span currencies is refused (`SealError::MixedCurrencies`) and the
   field stays empty on every mixed batch.
2. **The enclave certifies what it does not know.** The settlement
   signature binds `currency ‖ units ‖ atto`, but the value the processor
   later publishes is one the processor computed outside any enclave. The
   certifier and the originator of the amount are different systems.
3. **Every consumer re-implements the conversion.** The rate lookup, the
   rounding rule and the failure policy live in the consumer, so two SRAs
   built on this provider will settle the same record differently.
4. **The conversion has no reference.** Nothing checks the rate the service
   returned against an independent reference. A wrong rate is a wrong
   settlement with no signal.

This RFC moves the conversion into the provider, delivers the settlement
amount and the rate on the wire beside the fingerprint, checks the rate
against central-bank reference rates, and lets the seal certify a real
total. The fingerprint move (RFC-0015, `bdp-sync-fingerprint`) is the
precedent in every respect: a derived value computed where the data is,
delivered as an optional field with a reason when absent, and consumed in
place of the consumer's own computation.

## Out of Scope

- **Choosing the settlement currency.** The provider does not know it and
  does not store it. The consumer names it on every request (below).
- **Which exchange-rate service.** The provider speaks one gRPC contract
  defined in this repository; any service implementing it will do.
- **Conversion of the consumer's own records.** Modified records carry the
  rate so the consumer can convert a previous amount it holds and the
  provider does not.

## Design

### The settlement currency rides on the request

```protobuf
message ListTransactionsRequest {
  string consent_id = 1;
  string account_id = 2;
  oneof after { string cursor = 3; google.protobuf.Timestamp start_timestamp = 4; }
  google.protobuf.Timestamp end_timestamp = 5;

  // The currency the caller settles this consent in. Drives
  // settlement_amount and exchange_rate on every change and
  // BatchSeal.certified_total. Required: absent (UNSPECIFIED) is
  // INVALID_ARGUMENT, as is a code that is not ISO 4217.
  net.pso.common.v1.Currency settlement_currency = 6;
}
```

Per request, not per consent: the provider keeps no extra consent state, a
consumer that changes a consent's settlement currency needs no provider
migration, and the currency a seal totals in is the one on the request that
produced it. Two consumers reading the same consent in different currencies
get two correctly-converted streams; the seal each receives totals in its
own currency, which is the point of the seal carrying the currency.

### The rate service contract has its own repository

The exchange-rate service is an upstream like the fingerprint service. Its
contract lives in its own repository, `pso-currency-exchange-rate`
(contract only: no implementation, no client code), published to the Buf
Schema Registry as `buf.build/psonet/pso-currency-exchange-rate`, so that
any implementation can be swapped in, so that no consumer-side package
names leak into the provider, and so that the provider takes the IDL from
the registry at a pinned commit instead of copying it out of a checkout.
The contract is the one the service already serves — the same service,
method, messages and field numbers — with four deliberate changes: the
package, the shared `net.pso.common.v1` `Money` and `Currency` in place of
the service's own money type and alpha-code strings, no protovalidate, and
failures as gRPC statuses with typed trailer details in place of an error
carried in the response body. The service implementation adopts the result.

```text
pso-currency-exchange-rate/                                        buf.build/psonet/pso-currency-exchange-rate
  proto/net/pso/sra/exchange_rate/v1/exchange_rate_service.proto   CurrencyExchangeRateService, GetExchangeRate{Request,Response}
  proto/net/pso/sra/exchange_rate/v1/errors.proto                  the typed details a failing call carries in grpc-status-details-bin
  buf.yaml, buf.lock                                               deps: buf.build/psonet/pso-protobuf-common (Currency, Money, the
                                                                   error-detail options); buf.build/googleapis/googleapis (google.type.Interval)
```

`Currency`, `Money` and the `server_error` / `method_errors` options every
PSO contract annotates its typed details with are one shared module,
`pso-protobuf-common` (`net.pso.common.v1`), which the contract imports as
a buf dependency rather than vendoring a copy. The provider API imports the
same module: its `net.pso.sra.provider.common.v1` package keeps only what is
the provider's own — the typed error details and `Locale` — and its money
and error-metadata types are the shared ones, so a rate, a record amount
and a certified total are one `Money`. The service's `common.money.v1` file
is dropped for the same reason.

```protobuf
syntax = "proto3";
package net.pso.sra.exchange_rate.v1;                        // was: currency.v1

import "google/protobuf/timestamp.proto";
import "google/type/interval.proto";
import "net/pso/common/v1/currency.proto";                  // buf.build/psonet/pso-protobuf-common
import "net/pso/common/v1/errors.proto";
import "net/pso/common/v1/money.proto";
import "net/pso/sra/exchange_rate/v1/errors.proto";

service CurrencyExchangeRateService {
  // A historical `timestamp` returns the same rate on every call: the
  // provider re-derives totals on retry and the enclave signs them.
  //
  // Failures are gRPC statuses; a typed detail from errors.proto rides in
  // the grpc-status-details-bin trailer where the service can say more:
  //   INVALID_ARGUMENT   UnknownCurrencyError, UnsupportedSettlementCurrencyError   never retry
  //   NOT_FOUND          ExchangeRateNotFoundError                                  never retry
  //   UNAVAILABLE, RESOURCE_EXHAUSTED, DEADLINE_EXCEEDED   (no detail)              retry
  //   INTERNAL           (no detail)                                                never retry
  // The same table, machine-readable: option (net.pso.common.v1.method_errors).
  rpc GetExchangeRate(GetExchangeRateRequest) returns (GetExchangeRateResponse);
}

message GetExchangeRateRequest {
  net.pso.common.v1.Currency source_currency = 1;      // was: string (ISO alpha)
  net.pso.common.v1.Currency settlement_currency = 2;  // was: string (ISO alpha)
  google.protobuf.Timestamp timestamp = 3;
}

// Was: oneof result { GetExchangeRateResponseData data = 1; OperationError error = 2; }.
// The data message's fields move up unchanged; the error branch is gone.
message GetExchangeRateResponse {
  net.pso.common.v1.Currency source_currency = 1;  // was: string
  // 1 source_currency = rate, expressed in the settlement currency
  // (rate.currency), 18-decimal fixed point (units, atto).
  net.pso.common.v1.Money rate = 3;                // was: common.money.v1.Money
  google.protobuf.Timestamp last_updated_at = 4;
  google.type.Interval time_window = 5;
  repeated string data_sources = 6;
}
```

```protobuf
// net/pso/sra/exchange_rate/v1/errors.proto — the three details the old
// contract nested in the response, with their fields unchanged; each is
// packed as google.protobuf.Any into grpc-status-details-bin, the
// convention of the provider API and the fingerprint service. Each carries
// option (net.pso.common.v1.server_error) naming its category, retryability
// and status code.
message UnknownCurrencyError               { Currency currency_code = 1; }
message ExchangeRateNotFoundError          { Currency source_currency = 1; Currency settlement_currency = 2; }
message UnsupportedSettlementCurrencyError { Currency provided_settlement_currency = 1; repeated Currency supported_settlement_currencies = 2; }
```

The old `OperationError { type, code, message, is_retryable, data }` and
its `common.error.v1` package are gone: the status code and message carry
what `type`, `code` and `message` did, retryability follows the code as it
does for the fingerprint service, and the typed detail is the trailer's
`Any` rather than the body's.

What was removed with protovalidate and now lives in prose: every field
above was `required`; `Money.currency_code` was three characters; `attos`
was bounded below 10^18 and shared `units`' sign. The provider's `Money`
is unsigned and its `atto` is documented as below 10^18 already, and a
rate is never negative, so nothing the annotations enforced is lost for
this use.

What the contract says, as the client uses it:

- A successful call returns the rate as a `Money` whose `currency` is the
  settlement currency; `last_updated_at`, `time_window` and `data_sources`
  describe where it came from. The client records `time_window.start_time`
  in the delivered `exchange_rate.quoted_at`.
- A failed call is a `Status`. The client classifies by code
  (`UNAVAILABLE`, `RESOURCE_EXHAUSTED`, `DEADLINE_EXCEEDED`, `UNKNOWN`
  and, against the contract's advice, `INTERNAL` retryable, as the
  fingerprint client does; `INVALID_ARGUMENT`, `NOT_FOUND` permanent; an
  answer that does not match the queries fails the call retryably, while
  an unusable rate or an unknown item status stays that query's
  permanent answer) and refines by the
  typed detail in the trailer, mapping it to the skip reasons below; a
  status without a decodable detail keeps its code's classification. This
  is the decoder `bdp-fingerprint` already has.

What remains different from the rest of the repository, kept on purpose:

| Kept as is | Effect | Disposition |
|---|---|---|
| The gRPC method path follows the package: `/currency.v1.CurrencyExchangeRateService/GetExchangeRate` becomes `/net.pso.sra.exchange_rate.v1.CurrencyExchangeRateService/GetExchangeRate` | The service's existing callers break unless it serves both paths during the transition | The service serves both until its last caller has moved; the provider only ever calls the new one |
| `google.type.Interval` for `time_window` | A googleapis type not used elsewhere in the SRA API | A buf dependency of the contract module; `buf export` brings it along with the rest of the IDL, so nothing to vendor here |
| Whether a historical `timestamp` returns the same rate on every call | The provider re-derives totals on retry and the enclave signs them; a rate that drifts for a past instant breaks seal idempotency | Not a proto change; the contract's comment states it and the service must hold it — confirm with its implementer |

### A client crate

`crates/bdp-exchange-rate` follows `crates/bdp-fingerprint` one for one:

- A trait the pipeline depends on, so a test can substitute a table:

  ```rust
  pub trait ExchangeRateSource: Send + Sync {
      fn rate(&self, source: Currency, quote: Currency, at: DateTime<Utc>)
          -> impl Future<Output = Result<Rate, ExchangeRateError>> + Send;
  }
  ```

  `Rate` is an 18-decimal fixed point `(units: u64, atto: u64)` plus
  `quoted_at`. The same-currency case is answered locally as exactly one
  and never leaves the process.
- One gRPC implementation of the contract above over bindings the crate
  generates itself with volo-build, as `bdp-fingerprint` does — but from
  nothing committed: `build.rs` exports the contract's BSR module at a
  pinned commit into `OUT_DIR` with `buf export` — the module's own files
  plus its dependencies, `pso-protobuf-common` and `google.type.Interval` —
  and generates from there, so `buf` and the registry are build
  prerequisites (`bdp-idl-build`). The provider API's own dependency on
  `pso-protobuf-common` is declared in the workspace `buf.yaml` and pinned
  by `buf.lock`, which `bdp-grpc`'s build reads; the contract is imported by
  no local module, and buf refuses a dependency nothing imports, so its pin
  is a commit in the build script. `Money` to `Rate` and `time_window.start_time` to
  `quoted_at` on the way back, and a `Status` — code plus trailer detail —
  decoded into `ExchangeRateError`.
- `ExchangeRateError::is_retryable()` from the status code, as for the
  fingerprint client; the typed details map `UnknownCurrencyError` and
  `UnsupportedSettlementCurrencyError` to `UNSUPPORTED_PAIR` and
  `ExchangeRateNotFoundError` to `RATE_UNAVAILABLE`.
- A config block, required keys refused at startup, documented in every
  `config.example.conf`:

  ```hocon
  exchange_rate {
    endpoint = "https://rates.example:443"
    timeout = 5s
    tls { ca_certificate = "/etc/bdp/rates-ca.pem", server_name = "rates.example" }
  }
  ```

- Metrics, flat names like the rest of the registry:
  `exchange_rate_call_duration_seconds`,
  `exchange_rate_calls_total{outcome}` with outcome
  `ok | same_currency | retryable | permanent`.

### A stage in the sync pipeline

`crates/bdp-sync-exchange-rate` is a decorator over `TransactionSyncIntegration`
wrapping each change in a `ConvertedChange<C>`, exactly as
`FingerprintedChange<C>` does. The domain `Transaction` and its
`content_hash` are untouched.

```text
provider adapter → commitment → exchange-rate → fingerprint → prover → gRPC
```

- **Below the commitment stage**, for the reason `bdp-sync-fingerprint`
  gives for itself: a derived value has no place in the authenticated state
  whose roots chain across syncs, and a value that depends on an upstream's
  reachability must not move a record's hash.
- **Above the fingerprint stage** — it runs first, and the fingerprint
  stage wraps its change — because a record belongs in a settlement batch
  only when it can be settled. The fingerprint stage
  claims a record into the deduplication batch — a claim that cannot be
  undone, and one the batch's certified total is made over — so the
  settlement verdict must exist before the claim goes out. The fingerprint
  itself is a function of the record as the bank reported it and does not
  depend on the rate, so nothing about the claim changes for a record that
  is settled. The fingerprint stage wraps a `ConvertedChange<C>` and reads
  the verdict through `HasSettlement`; its eligibility gains one rule,
  evaluated last so the more specific reasons keep their identity: under a
  settlement currency, a record without a settlement amount is **not
  claimed**, delivered with `FINGERPRINT_SKIP_REASON_NOT_SETTLEABLE` beside
  its `settlement_amount_skip_reason` (and, for a refused rate, still its
  `exchange_rate` with route). Every request names a settlement currency
  (a request without one is rejected, see "What the wire carries"), so a
  claim always carries a settlement amount, which is what the seal totals
  (see "The certified total").
- **Above the prover**, delegating `ProvedChange` through the fingerprint
  stage to the commitment change so the RFC-0004 signing payload is
  byte-identical. The settlement amount is not under the per-change
  signature yet, for the same reason `F` is not (RFC-0015): binding it
  moves producer and verifiers together.

The stage first ran between the fingerprint stage and the prover, and the
consequence — a record **claimed and not converted**, leaving its batch
without a total — was written down rather than designed away. RFC-0018's
`refuse` mode made it bite: a rate the reference check refused could only
withhold the amount of a record already in the batch, so the batch went
unsealed. The order above is the "convertible" eligibility rule that
paragraph anticipated, and under `refuse` it extends to "checked":
a record whose rate the check could not judge is not settled and not
claimed either (RFC-0018 "Configuration").

Failure policy is the fingerprint stage's:

| Outcome | Effect |
|---|---|
| Same currency | `settlement_amount = amount`, rate exactly one; claimed |
| Rate obtained (and, under `refuse`, checked within tolerance) | `settlement_amount`, `exchange_rate` set; claimed |
| Retryable error (transport, deadline, rate-limited, `INTERNAL`, an answer that does not match the queries) | The request fails with a retryable status before any claim of the page goes out; the cursor does not advance; the consumer retries the page |
| Permanent error (unsupported pair, no rate for the instant, an unusable rate, a batch refused as too large, overflow) | Delivered with `settlement_amount_skip_reason` and **not claimed**: `fingerprint_skip_reason = NOT_SETTLEABLE`; the batch totals and seals over the records that were |
| Reference check refused (`refuse` mode: a breach, or a check that could not run) | As a permanent error, with `RATE_OUT_OF_TOLERANCE` or `RATE_UNCHECKED` and the rate still on `exchange_rate` (RFC-0018); a check waiting on a bank's first answer fails the request as a retryable error instead |
| No `settlement_currency` on the request | The request fails with `INVALID_ARGUMENT` before anything loads, as for a code that is not ISO 4217: without a settlement currency no record could be settled, so none could be claimed |

### What the wire carries

Derived data sits on `TransactionChange` beside the fingerprint, not on
`Transaction`, which stays the bank's facts. Field numbers 9–11 are free (8 is `prev_value`, RFC-0011).

```protobuf
message TransactionChange {
  ChangeType change_type = 1;
  Transaction transaction = 2;
  CommitmentProof prev_proof = 3;
  CommitmentProof curr_proof = 4;
  bytes signature = 5;
  bytes fingerprint = 6;
  FingerprintSkipReason fingerprint_skip_reason = 7;

  // The record's amount in the request's settlement currency, rounded
  // half-up to 18 decimals. Equal to `transaction.amount` when the
  // currencies match. Absent when settlement_amount_skip_reason is set.
  net.pso.common.v1.Money settlement_amount = 9;
  // The rate the amount was converted at, so a consumer can convert a
  // previous amount it holds for a MODIFIED record with the same rate.
  ExchangeRate exchange_rate = 10;
  SettlementAmountSkipReason settlement_amount_skip_reason = 11;
}

enum FingerprintSkipReason {
  // ... RFC-0015's values ...
  // The request named a settlement currency and the record has no
  // settlement_amount in it; settlement_amount_skip_reason says why. A
  // record belongs in a settlement batch only when it can be settled,
  // so it was not claimed.
  FINGERPRINT_SKIP_REASON_NOT_SETTLEABLE = 11;
}

// In net.pso.sra.provider.transaction.v1. 1 `source` = `rate`, where
// rate.currency is the settlement currency and (units, atto) the
// 18-decimal fixed point — the same shape the rate service returns.
message ExchangeRate {
  net.pso.common.v1.Currency source = 1;
  net.pso.common.v1.Money rate = 2;
  // The instant the rate stands for (the start of the service's time
  // window, not the wall clock of the reply).
  google.protobuf.Timestamp quoted_at = 3;
}

enum SettlementAmountSkipReason {
  SETTLEMENT_AMOUNT_SKIP_REASON_UNSPECIFIED = 0;
  SETTLEMENT_AMOUNT_SKIP_REASON_NO_RECORD = 1;              // REMOVED change, nothing to convert
  SETTLEMENT_AMOUNT_SKIP_REASON_NO_SETTLEMENT_CURRENCY = 2; // never sent: such a request is rejected
  SETTLEMENT_AMOUNT_SKIP_REASON_UNSUPPORTED_PAIR = 3;
  SETTLEMENT_AMOUNT_SKIP_REASON_RATE_UNAVAILABLE = 4;       // no rate for that instant
  SETTLEMENT_AMOUNT_SKIP_REASON_RATE_OUT_OF_TOLERANCE = 5;  // reference check, refuse mode
  SETTLEMENT_AMOUNT_SKIP_REASON_SERVICE_ERROR = 6;
  SETTLEMENT_AMOUNT_SKIP_REASON_AMOUNT_OVERFLOW = 7;
  SETTLEMENT_AMOUNT_SKIP_REASON_NOT_CONSUMPTION = 8;
  SETTLEMENT_AMOUNT_SKIP_REASON_NO_QUOTE_INSTANT = 9;
  SETTLEMENT_AMOUNT_SKIP_REASON_RATE_UNCHECKED = 10;        // reference check could not run, refuse mode (RFC-0018)
  SETTLEMENT_AMOUNT_SKIP_REASON_NOT_SETTLED = 11;           // pending or cancelled: rated at settlement only
}
```

The `REMOVED` change carries no record and so no amount; the consumer
already holds the previous settlement amount for it. A consumer MUST
tolerate a skip reason it does not know, in either enum.

### Arithmetic and the quote instant

- `Money` is `(base: u64, atto: u64)` at 10^-18 and the rate is 18-decimal
  fixed point. The product is formed in `u128` and rounded **half-up to 18
  decimals**. This is the rule the consumers already apply and must keep
  applying while both compute, so the two can be compared bit for bit.
  Conformance vectors (amount, rate, expected) live in the crate and are
  exported for a consumer to run against the implementation it retires.
- The quote instant is **the record's settlement time**, and only a
  settled (posted) record is quoted: a pending or cancelled record carries
  `NOT_SETTLED` and no rate, and a posted record without a settlement time
  carries `NO_QUOTE_INSTANT`. Settlement is the instant the record's
  fingerprint and claim pool are already taken from (RFC-0015), so the
  rate, the reference check's quote day (RFC-0018) and the seal read one
  instant. A settlement day the reference banks publish nothing on is
  served by their latest publication within `lookback_days` before it.
- The instant is a property of the record, never the wall clock, and the
  service contract requires a historical instant to answer identically on
  every call. Together these make the total deterministic: a retried sync
  re-proposes the identical seal tuple (RFC-0015) and re-derives the
  identical total.

### Egress and classification

The exchange-rate service is an upstream the enclave talks to. Its
connection is configured the way the fingerprint service's is
(`exchange_rate.tls_enabled`, an optional `tls { ca_certificate,
server_name }` block), and the endpoint and transport are logged at boot.

The endpoint and the CA are disclosed in the attested runtime manifest
since schema 7 (RFC-0018 stage 3: `exchange_rate_endpoint`,
`exchange_rate_pins`), which resolved what this RFC first deferred.
RFC-0016's `upstream_pins` stay, by definition, the CA digests of the
*provider's* upstream client and are what the verifier's per-provider
policy is checked against; the rate service has its own field. With the
disclosure the trust semantics became those of `upstream_pins`: a
configured `ca_certificate` is trusted **exclusively**, no longer added
to the platform roots, so the pins name exactly the CAs the client
accepts and an empty list means the platform root store (or plaintext).

The request carries `(source, quote, at)` and nothing else. No amount, no
identifier and no account leaves the enclave, so the upstream learns which
currency pairs a deployment converts at which instants and nothing about
whose records they were. `docs/data-flow-and-classification.md` gains the
row.

### Batch rate lookup

The stage above asks the service for one rate per foreign-currency record,
eight calls in flight per page. A page of a hundred such records is a
hundred round trips for what is usually a handful of distinct answers,
because records on a page share days and a service quotes at some
granularity (`time_window`). The contract gains one additive method, and
the client gains the batching around it.

**Rates, not conversions.** The batch asks for rates only. The enclave
keeps computing `amount × rate` in measured code, half-up to 18 decimals,
so a consumer recomputes every settlement amount from the delivered rate
exactly as today, and nothing the service returns is signed without being
re-derived. A service that converted amounts would also receive the
amounts, which today never leave the enclave (see "Egress and
classification"); the batch discloses exactly what the single call does,
`(source, settlement, at)`, plus a request-local index.

**Request-local references.** Items are matched by a `ref` the client
assigns per request — never by fingerprint, which is the deduplication
committee's identifier and would make records linkable across services,
and never by anything derived from the record.

```protobuf
service CurrencyExchangeRateService {
  rpc GetExchangeRate(GetExchangeRateRequest) returns (GetExchangeRateResponse);
  // Same determinism promise as GetExchangeRate: a historical instant
  // answers identically on every call, in a batch or alone.
  rpc BatchGetExchangeRates(BatchGetExchangeRatesRequest) returns (BatchGetExchangeRatesResponse);
}

message BatchGetExchangeRatesRequest {
  net.pso.common.v1.Currency settlement_currency = 1;
  message Query {
    uint32 ref = 1;                                  // request-local, echoed back
    net.pso.common.v1.Currency source_currency = 2;
    google.protobuf.Timestamp timestamp = 3;
  }
  repeated Query queries = 2;                        // at most MAX_BATCH (256), a hard limit of the contract; the client chunks
}

message BatchGetExchangeRatesResponse {
  enum ItemStatus {
    ITEM_STATUS_UNSPECIFIED = 0;
    ITEM_STATUS_OK = 1;
    ITEM_STATUS_UNKNOWN_SOURCE_CURRENCY = 2;         // never retry
    ITEM_STATUS_RATE_NOT_FOUND = 3;                  // no rate for that instant; never retry
  }
  message Result {
    uint32 ref = 1;
    ItemStatus status = 2;
    GetExchangeRateResponse rate = 3;                // set only when status == OK
  }
  repeated Result results = 1;                       // exactly one per query
}
```

**Two levels of failure.** Everything retryable is call-level and stays a
gRPC status with the `method_errors` annotation, as for the single call:
`UNAVAILABLE`, `RESOURCE_EXHAUSTED`, `DEADLINE_EXCEEDED` retry;
`INVALID_ARGUMENT` with `UnsupportedSettlementCurrencyError` for the
batch's one settlement currency, `INVALID_ARGUMENT` with
`BatchTooLargeError` for a batch over the contract's hard limit of 256 (an
empty detail: the bound is fixed, no service may announce one of its own,
and the caller knows how many queries it sent), and `INTERNAL` never
retry. What is left per item is permanent and a closed
set, so it is an enum rather than a `google.rpc.Status` per item: the
client knows the currency and instant it asked for, so the error needs no
payload. A consumer MUST tolerate an `ItemStatus` it does not know.

**Client mapping.** `UNKNOWN_SOURCE_CURRENCY` is skip reason
`UNSUPPORTED_PAIR`; `RATE_NOT_FOUND` is `RATE_UNAVAILABLE`; an unknown
status value is treated as `RATE_UNAVAILABLE` and counted
(`exchange_rate_batch_unknown_status_total`). A response that is missing a
`ref`, repeats one, or answers a `ref` never asked is malformed and fails
the call as permanent, since the client cannot tell which records it
covers.

**Client behaviour.** `ExchangeRateSource` gains
`rates(&[Query]) -> Vec<Result<Rate, ExchangeRateError>>` with a default
implementation that loops over `rate`, so a table in a test and a service
without the batch method keep working. The gRPC implementation:

1. collects a page's foreign-currency records and deduplicates them to
   distinct `(source, at)` keys — records at the same instant are one
   query;
2. answers from a **session cache** first: a rate whose `time_window`
   covers another record's instant is reused without asking, so the cut
   applies even before the service adopts the method;
3. chunks the remaining keys at `MAX_BATCH` and issues the chunks with the
   existing concurrency bound, the per-call deadline scaled by chunk size
   from `timeout_secs`. `MAX_BATCH` is the contract's hard limit, so a
   `BatchTooLargeError` is a service that violates the contract: the call
   fails as permanent and the client never re-chunks;
4. maps results back by `ref` and applies the conversion per record.

The stage therefore moves from streaming records through eight concurrent
single calls to a per-page collect, deduplicate, fetch once, apply
pattern — the same shape the fingerprint stage already has for claiming a
page. Whether the service offers the batch method is a capability the
client learns from an `UNIMPLEMENTED` status on first use and remembers
for the process lifetime, falling back to single calls; the
`exchange_rate.batch = false` key forces the fallback.

The RFC-0018 reference check is unaffected: its decorator checks each
returned rate as it does today, per record, after the batch returns.

### The reference check

> Superseded in detail by [RFC-0018](0018-reference-rate-check.md). The
> paragraphs below are the original sketch; RFC-0018 replaces the
> configuration block, moves the banks from the manifest's pins to
> per-sync attested evidence, and specifies the cache and the route.

An exchange-rate service is one source. The stage checks each rate it
applies against the reference rate of the quote currency's central bank,
using the `pso-cbr-providers` crate (one `RateProvider` trait over the
ECB, Bank of England, Federal Reserve, Bank of Japan, Bank of Russia,
CFETS, Norges Bank and NBP; a `Registry` binding each home currency to its
bank; `rebased` for cross pairs; `carry_forward` for the days a bank does
not publish).

- Reference for `(source, quote)` is the quote currency's home bank; a
  pair neither bank publishes is rebased through one both publish.
- Central banks publish one reference rate per business day, so the
  reference for an instant is `carry_forward::snapshot` over the bank's
  lookback, and the age of the carried value is recorded.
- The crate stores nothing by design. The stage keeps an in-process cache
  keyed by `(bank, day)` so one sync fetches each day once, and fetches
  reference rates off the sync path where it can.
- The check is `|rate / reference − 1| ≤ max_ratio`. Configuration:

  ```hocon
  exchange_rate.deviation {
    max_ratio = 0.02
    mode = "warn"        # or "refuse"
    lookback_days = 14
  }
  ```

  In `warn` the stage records `exchange_rate_deviation_ratio{pair}` (a
  histogram) and `exchange_rate_deviation_breaches_total{pair}` and
  converts anyway. In `refuse` a breach delivers the record with
  `RATE_OUT_OF_TOLERANCE`; the page still succeeds. A deployment starts in
  `warn` and moves to `refuse` once the distribution for its pairs is
  known.
- The reference must stay independent of the service under check. If the
  exchange-rate service itself starts serving central-bank data, the stage
  keeps fetching its reference from the banks.
- Each central bank is another upstream from the enclave and joins the
  manifest's pins.

### The certified total

With every claimed record carrying a `settlement_amount` in the request's
currency — the pipeline order above guarantees it — RFC-0015's step "sums
the certified total over exactly the records this sync claimed, in one
currency" becomes: sum `settlement_amount` over the claimed records. The
fingerprint stage's `Claim` carries the settlement amount, so the prover's
tally needs no change and no `SealError::Unconverted` is needed: a claimed
record without a settlement amount cannot exist under a settlement
currency. Every request names one, so `SealError::MixedCurrencies` is
gone: the claims carry no currency of their own, and the prover totals
every batch in the request's settlement currency. The `settle_sig` body's
`u16le(currency) ‖ u64le(units) ‖ u64le(atto)` is thereby a statement the
enclave can make about every batch, and the consumer's check — recompute the sum from the
delivered settlement amounts over the fingerprinted records and compare
before submitting — is the one the `BatchSeal` comment already promises.
The request's `settlement_currency` is the currency of the seal.

### The consumer's side

What a transaction processor does to adopt this, in order:

1. Send `settlement_currency` on every `ListTransactionsRequest`.
2. Use the delivered `settlement_amount`; for a MODIFIED record convert the
   previous amount it holds with the delivered `exchange_rate`. Its own
   rate client, and the configuration, alerts and runbooks that came with
   it, go in the same change: there is no fallback and no dual-run window.
   The conformance vectors this repository exports are what shows the two
   implementations agreed before the switch.
3. Treat a change with `settlement_amount_skip_reason` as a skipped record
   with that reason.
4. Before publishing a batch, recompute the sum of the delivered settlement
   amounts over the claimed records and compare with
   `BatchSettlement.certified_total` (`BatchSeal.certified_total` before
   RFC-0015 Stage 6 settled a sync once); refuse to publish on a mismatch.

## Stages

Stage 1 is a prerequisite for the rest; stages 3 and 4 are independent of
each other.

### Stage 1 — The provider converts — *implemented*

- `settlement_currency` on the request, carried to the converting stage
  in `LoadingOptions` beside `end_timestamp` (a request constant every
  stage forwards unchanged, not batch state that changes between pages);
  the contract's IDL exported from its BSR module at build time, at a pinned
  commit, with the bindings generated in `bdp-exchange-rate` (the `ExchangeRateSource` trait, the
  gRPC adapter with status-plus-trailer decoding, the `exchange_rate`
  config section, `is_retryable`, three metrics); `bdp-sync-exchange-rate`
  between fingerprint and prover (`ConvertedChange`, `NotConverted`,
  bounded-concurrency lookups in page order, retryable → the request
  fails, permanent → a reason on the record); fields 9–11 on
  `TransactionChange` plus `ExchangeRate` and `SettlementAmountSkipReason`;
  `vectors/conversion.json` with fifteen half-up cases the crate's tests
  pin; the mock provider dials the service like any other upstream and
  hosts nothing itself; every provider's example and default configuration
  documents the section.
- **Milestone**: met as far as this repository can show — the stage's tests
  cover the same-currency path, a foreign record quoted at its
  settlement instant, a record not yet settled, a request without a settlement currency, removals
  and non-consumption records, a retryable failure failing the request,
  permanent failures delivering their reasons, and the currency travelling
  to the next page; `buf lint` passes; the vectors pass in the crate. What
  remains outside it: the vectors run against the consumer's retiring
  implementation (stage 2), and manifest disclosure (follow-up).
- **Follow-ups**: disclosing the rate service in the runtime manifest needs
  a schema bump and a verifier update.

### Stage 2 — The consumer adopts — *planned, external*

- The four steps under "The consumer's side", as one replacement rather
  than a staged migration. Owned by whoever runs the transaction
  processor; this repository's part is the contract, the vectors and this
  document.
- **Milestone**: the consumer publishes from delivered amounts only and
  holds no rate client.

### Stage 3 — The reference check — *superseded by RFC-0018*

- Specified in full by [RFC-0018](0018-reference-rate-check.md): the
  central-bank reference as attested evidence on the commitment, the
  route graph for pairs no single bank publishes, the bounded cache, and
  the verifier's checks. The sketch under "The reference check" above is
  kept for the record; where the two differ, RFC-0018 governs.
- `RATE_OUT_OF_TOLERANCE` (5) stays the skip reason a breach delivers in
  `refuse` mode.

### Stage 4 — The certified total — *implemented in the provider*

- The pipeline order under "A stage in the sync pipeline": the fingerprint
  stage above the exchange-rate stage, claiming only settled records, the
  claim carrying the settlement amount; `NOT_SETTLEABLE` (11) on
  `FingerprintSkipReason` and `RATE_UNCHECKED` (10) on
  `SettlementAmountSkipReason`; a request without a settlement currency
  refused, so `MixedCurrencies` removed and `Unconverted` not needed.
- **Milestone**: met in `crates/bdp-sync-fingerprint/tests/against_a_fake_service.rs`
  — a batch with a record the reference check refused seals over the
  settled one, `certified_total` in the request's currency. What remains
  outside this repository's tests: the CLI showing the sum it recomputed
  from a mixed-currency stream equals the certified one.

### Stage 5 — Batch rate lookup — *implemented*

- The contract change in `pso-currency-exchange-rate`
  (`BatchGetExchangeRates`, `ItemStatus`, `BatchTooLargeError`), written
  against the contract as it fixed the sketch above: result order is
  unspecified and answers are matched by `ref`; an empty batch is valid;
  two queries may name one `(source, timestamp)` under different refs; a
  batch over the contract's hard limit of 256 is `INVALID_ARGUMENT` with
  an empty `BatchTooLargeError` (the bound is fixed and the caller knows
  what it sent), no service may announce a bound of its own, and a
  duplicate `ref` or missing
  `timestamp` is `INVALID_ARGUMENT` without a detail. `rates` on
  `ExchangeRateSource` (`(session, quote, &[RateQuery]) → Result<Vec<Result<Rate>>>`,
  outer failure for the call, inner per query) with its default over
  `rate`; the session cache by `time_window`, owned by the stage as
  `ConversionBatchInfo` and travelling from page to page of one sync;
  deduplication, chunking at 256 with the per-chunk deadline
  `timeout_secs × ⌈n/64⌉`, `ref` mapping and the malformed-response rule;
  `BatchTooLargeError` a permanent call-level failure, never re-chunked,
  since the client already chunks at the contract's limit; the
  `UNIMPLEMENTED` fallback (single calls one
  currency at a time in instant order, so each window serves the instants
  after it) and `exchange_rate.batch`; `exchange_rate_batch_size`,
  `exchange_rate_batch_unknown_status_total` and the `cache_hit` outcome;
  the stage's per-page collect, deduplicate, fetch once, apply.
- A permanent call-level failure — a malformed batch answer, a settlement
  currency the service does not quote into — follows the fingerprint
  stage: the page is served and every record that needed a rate carries
  the mapped reason (`SERVICE_ERROR` for a malformed answer,
  `UNSUPPORTED_PAIR` for the currency); records needing no call are
  unaffected. Only retryable failures fail the request.
- **Contract pin**: `CONTRACT_COMMIT` in `crates/bdp-exchange-rate/build.rs`
  names the v0.3.0 release of `pso-currency-exchange-rate`, the first with
  `BatchGetExchangeRates`. The service implementer adopts the contract
  independently; a deployment whose service has not is served through the
  fallback.
- **Milestone**: met in `crates/bdp-sync-exchange-rate/tests/against_a_fake_service.rs`
  over the real gRPC source and the crate's fake service — a page of a
  hundred EUR records over ten distinct days costs one batch call against
  a fake that implements the method and ten single calls against one
  that does not; every per-item status maps to its skip reason; a
  duplicate `ref` fails the call as permanent and the page is served with
  `SERVICE_ERROR` on the records that needed a rate.

## Wire Compatibility

The settlement fields themselves are additive: a new request field, three
new fields on `TransactionChange`, one new enum and one new message. A
consumer that sends no `settlement_currency` sees the stream it sees today
plus a skip reason it may ignore. The exchange-rate contract is a separate
module in its own repository and does not enter this one's buf module.

What is not additive is the move of the provider API's `Currency`, `Money`
and error metadata onto `pso-protobuf-common`, shipped in the same major.
On the wire nothing changes — the same field numbers, enum values and
extension numbers, so a 2.x client still decodes a 3.0 stream — but every
generated client changes: `Money` and `Currency` are now
`net.pso.common.v1` types, the `server_error` / `method_errors` options
live there, and the `OperationError` detail's type URL is
`type.googleapis.com/net.pso.common.v1.OperationError`. The provider's own
typed details (`ConsentNotFoundError` and the rest) keep their package and
type URLs. `buf breaking` against the 2.x line reports exactly this set —
two deleted files, the metadata types deleted from the provider's
`errors.proto`, two fields whose type name changed — and the release is
the 3.0 major. The rate service's package rename is breaking for *its*
callers (the method path changes), not for callers of the provider; the
service serves both paths through the transition.

## Open Questions

- **Which reference for a pair neither home bank publishes directly.**
  Rebasing through USD or EUR is exact arithmetic on two published rates;
  the RFC leaves the base to the registry's bindings and records it in the
  deviation metric's labels.
- **Whether `refuse` ever becomes the default.** A wrong reference (a stale
  carry-forward across a holiday, a redenomination) refuses honest records;
  the default stays `warn` until the distribution is known per pair.
- **Binding the settlement amount under the per-change signature.** Same
  question as for `F` (RFC-0015): worth doing, and it moves producer and
  verifiers together, so it is its own RFC.
