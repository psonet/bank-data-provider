# bdp-exchange-rate

Client for the exchange-rate service (RFC-0017). The sync pipeline converts
each consumption record's amount into the currency the caller settles the
consent in; this crate obtains the rate and applies it.

The pipeline stage that uses it is
[`bdp-sync-exchange-rate`](../bdp-sync-exchange-rate/). This crate answers
one question — what is the rate — and one calculation — what is this amount
at that rate — and classifies failures (`ExchangeRateError::is_retryable`)
so the stage can decide whether to fail the request or deliver the record
without a settlement amount.

## Modules

| Module | Purpose |
|--------|---------|
| `client` | `ExchangeRateSource` (`rate` for one pair, `rates` for a page) and its gRPC implementation: deduplication, the session cache, batching with chunking and `ref` matching, the single-call fallback, and the typed-detail decoding of a failed call's trailer |
| `session` | `RateSession`: the per-sync cache of rates by validity window, and the tally of calls the stage turns into metrics |
| `config` | The `exchange_rate` configuration section, including the `reference` block `bdp-reference-rate` reads (RFC-0018) |
| `error` | Failure classification, for the stage and for metric labels |
| `rate` | `Rate`, and `convert`: amount × rate, half-up to 18 decimals; `vectors/conversion.json` pins the cases a consumer converting on its own must reproduce |
| `fake` (feature `test-util`) | An in-process implementation of the contract for tests and the `rates_standin` example, with knobs for a service lacking the batch method, bounding a batch, or answering wrongly |

## One call per page

`ExchangeRateSource::rates(&session, quote, &[RateQuery]) -> Result<Vec<Result<Rate>>>`
takes every rate a page of records needs. The outer `Result` is the call's:
its failure is retryable or permanent as a single call's is, and the stage
fails the request or serves the page accordingly. Each inner `Result` is one
query's and always permanent: no such currency, no rate at that instant.
The default implementation loops over `rate`, so a table in a test and a
decorator over another source need implement only what they change.

The gRPC implementation:

1. deduplicates the queries to distinct `(currency, instant)` pairs;
2. answers from the `RateSession` first — a rate whose `time_window` covers
   the instant is reused, quoted at the window's start exactly as the service
   would have quoted it; the stage creates the session when a sync starts and
   hands it to every page, so a rate lives as long as the sync;
3. chunks the rest at 256 (`MAX_BATCH`, the contract's hard limit, which no
   service may lower) and issues the chunks under `max_concurrent_calls`,
   each with the deadline `timeout_secs × ⌈queries / 64⌉`. A
   `BatchTooLargeError` is therefore a service that violates the contract:
   the call fails as permanent (`BatchTooLarge`), and the client neither
   repeats nor re-chunks the batch;
4. matches results by `ref`. An answer for a `ref` never asked, one answered
   twice, or one left unanswered fails the call as permanent
   (`MalformedResponse`): the client cannot tell which queries the answers
   cover. `ITEM_STATUS_UNKNOWN_SOURCE_CURRENCY` is `UnknownCurrency`,
   `ITEM_STATUS_RATE_NOT_FOUND` is `RateNotFound`, and a status this client
   does not know is `UnknownItemStatus` — the stage maps the last two to
   `RATE_UNAVAILABLE` and counts the unknown ones.

A service that answers `BatchGetExchangeRates` with `UNIMPLEMENTED` is
remembered as lacking it for the rest of the process, logged once, and asked
one rate at a time: one currency at a time in instant order, so each
answer's window serves the instants after it, the currencies concurrent under
`max_concurrent_calls`. `exchange_rate.batch = false` forces that from the
start.

Metrics, reported by the stage from the session's tally:
`exchange_rate_calls_total{outcome}` (`ok`, a failure label, or `cache_hit`
per query answered without a call), `exchange_rate_call_duration_seconds`,
`exchange_rate_batch_size`, `exchange_rate_batch_unknown_status_total`.

## The contract IDL

The service speaks `net.pso.sra.exchange_rate.v1.CurrencyExchangeRateService`,
published to the Buf Schema Registry as
[`buf.build/psonet/pso-currency-exchange-rate`](https://buf.build/psonet/pso-currency-exchange-rate).
That module depends on
[`buf.build/psonet/pso-protobuf-common`](https://buf.build/psonet/pso-protobuf-common)
for `net.pso.common.v1.{Currency,Money}` and the error-detail options, and on
googleapis for `google.type.Interval`.

Nothing of the contract is committed here. `build.rs` exports the module at
one pinned BSR commit — dependencies included — into `OUT_DIR` with
`buf export` (through [`bdp-idl-build`](../bdp-idl-build/)) and generates the
volo bindings from it. Building therefore needs the `buf` CLI and, on a cold
build directory, the registry.

The pin is the `CONTRACT_COMMIT` constant in `build.rs`, with its release
label beside it. To take a new contract release, resolve the label:

```sh
buf registry module label info buf.build/psonet/pso-currency-exchange-rate:<label>
```

and replace the commit; the next `cargo build` regenerates.

### Developing against an unpublished contract

A contract change is written in its own repository before it is published,
and the client that adopts it is written before the pin can move. For that
window, point the build at a local checkout of the contract module — the
directory holding its `buf.yaml`:

```sh
BDP_IDL_SOURCE_PSO_CURRENCY_EXCHANGE_RATE=../pso-currency-exchange-rate cargo build -p bdp-exchange-rate
```

`buf export` then reads the module from that directory (its dependencies
still come from the registry, at the commits the checkout's `buf.lock`
names), `CONTRACT_COMMIT` is ignored, and the build prints a
`cargo:warning` saying so. The variable's name is derived from the module
path's last segment; `bdp-idl-build` documents the rule. It is a developer
convenience only: a release build sets none of these variables and builds
from the pin.

### A stand-in service

`cargo run -p bdp-exchange-rate --features test-util --example rates_standin`
serves the contract on `RATES_STANDIN_LISTEN` (default `127.0.0.1:9091`),
quoting every pair at `RATES_STANDIN_RATE` (default `1.1`) with day-long
windows; `RATES_STANDIN_BATCH=false` makes it answer the batch method with
`UNIMPLEMENTED`, for an end-to-end run of the fallback.

Why a literal commit and not `deps:` in the workspace `buf.yaml`: buf
resolves a dependency only for a module that imports it, and no `.proto` in
this repository imports the contract — the provider is a client of the
service. `pso-protobuf-common`, which the provider API does import, *is* a
`buf.yaml` dependency and `bdp-grpc` reads its pin from `buf.lock`.
